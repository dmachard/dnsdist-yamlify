package yamlify

import (
	"fmt"
	"net"
	"strings"

	"github.com/yuin/gopher-lua/ast"
)

// handleRule converts addAction/addResponseAction/cache rule calls into a YAML rule entry.
func (c *converter) handleRule(line int, fn, section string, isResp bool, call *ast.FuncCallExpr) StatementResult {
	if len(call.Args) < 2 {
		return StatementResult{line, "FuncCall", fn, LevelUnsupported, fn + "() requires 2 arguments"}
	}
	sel, sLvl, sReason := c.convertSelector(call.Args[0])
	act, aLvl, aReason := c.convertAction(call.Args[1], isResp)
	if sel != nil && act != nil {
		rule := map[string]any{"selector": sel, "action": act}
		if len(call.Args) >= 3 {
			if m, ok := evalMap(call.Args[2], c.env); ok && m["name"] != nil {
				rule["name"] = m["name"]
			}
		}
		appendList(c.doc, section, rule)
		// Track custom Lua functions (and transitive helpers) embedded inline so they are not duplicated in RemainingLua.
		for _, m := range []map[string]any{sel, act} {
			for _, k := range []string{"function_code", "alter_function_code"} {
				if code, ok := m[k].(string); ok {
					if idx := strings.LastIndex(code, "return "); idx != -1 {
						c.markFuncUsed(strings.TrimSpace(code[idx+7:]))
					}
				}
			}
		}
	}
	if sLvl == LevelUnsupported {
		return StatementResult{line, "FuncCall", fn, LevelUnsupported, sReason}
	}
	if aLvl == LevelUnsupported {
		return StatementResult{line, "FuncCall", fn, LevelUnsupported, aReason}
	}
	if sLvl == LevelPartial {
		return StatementResult{line, "FuncCall", fn, LevelPartial, sReason}
	}
	if aLvl == LevelPartial {
		return StatementResult{line, "FuncCall", fn, LevelPartial, aReason}
	}
	return StatementResult{line, "FuncCall", fn, LevelSupported, ""}
}

// convertSelector translates a Lua selector expression (shorthand string/table, combinator, or *Rule call) to YAML.
func (c *converter) convertSelector(expr ast.Expr) (map[string]any, Level, string) {
	if v, ok := evalLiteral(expr, c.env); ok {
		vals := toSlice(v)
		if isNetmaskList(vals) {
			return map[string]any{"type": "NetmaskGroup", "netmasks": vals}, LevelSupported, ""
		}
		return map[string]any{"type": "QNameSuffix", "suffixes": vals}, LevelSupported, ""
	}
	call, ok := expr.(*ast.FuncCallExpr)
	if !ok {
		return nil, LevelUnsupported, "Non-declarative selector expression"
	}
	fn, recv, isMethod := callInfo(call)
	if isMethod && fn == "slice" && c.objects[recv] == "TimedIPSetRule" {
		return map[string]any{"type": "TimedIPSet", "set_name": recv}, LevelSupported, ""
	}
	switch fn {
	case "LuaRule", "LuaFFIRule":
		out, _ := c.applyRuleDef(c.schema.SelectorsByLua[fn], call)
		_, hasName := out["function_name"]
		_, hasCode := out["function_code"]
		_, hasFile := out["function_file"]
		if !hasName && !hasCode && !hasFile {
			return nil, LevelPartial, fmt.Sprintf("Lua callback selector %s()", fn)
		}
		return out, LevelPartial, fmt.Sprintf("Lua callback selector %s()", fn)
	case "AndRule", "OrRule":
		if len(call.Args) != 1 {
			return nil, LevelPartial, fn + "() with dynamic argument"
		}
		tbl, ok := call.Args[0].(*ast.TableExpr)
		if !ok {
			return nil, LevelPartial, fn + "() with dynamic argument"
		}
		var subs []any
		lvl, reason := LevelSupported, ""
		for _, f := range tbl.Fields {
			sub, sl, sr := c.convertSelector(f.Value)
			if sl == LevelUnsupported {
				return nil, LevelUnsupported, sr
			}
			if sl == LevelPartial {
				lvl, reason = LevelPartial, sr
			}
			if sub != nil {
				subs = append(subs, sub)
			}
		}
		return map[string]any{"type": strings.TrimSuffix(fn, "Rule"), "selectors": subs}, lvl, reason
	case "makeRule":
		if len(call.Args) != 1 {
			return nil, LevelUnsupported, "makeRule() requires 1 argument"
		}
		return c.convertSelector(call.Args[0])
	case "NotRule":
		if len(call.Args) != 1 {
			return nil, LevelUnsupported, "NotRule() requires 1 argument"
		}
		sub, sl, sr := c.convertSelector(call.Args[0])
		if sub == nil {
			return nil, sl, sr
		}
		return map[string]any{"type": "Not", "selector": sub}, sl, sr
	case "KeyValueStoreLookupRule":
		if len(call.Args) < 2 {
			return nil, LevelUnsupported, "KeyValueStoreLookupRule() requires 2 arguments"
		}
		kvsName, ok := c.evalArg(call.Args[0]).(string)
		if !ok || c.objects[kvsName] == "" {
			return nil, LevelPartial, "KeyValueStoreLookupRule() references dynamic KVS"
		}
		return map[string]any{"type": "KeyValueStoreLookup", "kvs_name": kvsName, "lookup_key_name": c.convertLookupKey(call.Args[1])}, LevelSupported, ""
	case "QNameSetRule":
		if len(call.Args) >= 1 {
			if ident, isIdent := call.Args[0].(*ast.IdentExpr); isIdent {
				if ds, ok := c.dnsSets[ident.Value]; ok && ds.static {
					return map[string]any{"type": "QNameSet", "qnames": ds.suffixes}, LevelSupported, ""
				}
				if _, inEnv := c.env[ident.Value]; !inEnv {
					return nil, LevelPartial, fmt.Sprintf("%s() references dynamic Lua variable %q", fn, ident.Value)
				}
			}
		}
	case "SuffixMatchNodeRule", "QNameSuffixRule":
		if len(call.Args) >= 1 {
			if ident, isIdent := call.Args[0].(*ast.IdentExpr); isIdent {
				if smn, ok := c.smns[ident.Value]; ok && smn.static {
					out := map[string]any{"type": "QNameSuffix", "suffixes": smn.suffixes}
					if len(call.Args) >= 2 {
						if q, ok := evalLiteral(call.Args[1], c.env); ok {
							if qb, ok := q.(bool); ok {
								out["quiet"] = qb
							}
						}
					}
					return out, LevelSupported, ""
				}
				if _, inEnv := c.env[ident.Value]; !inEnv {
					return nil, LevelPartial, fmt.Sprintf("%s() references dynamic Lua variable %q", fn, ident.Value)
				}
			}
		}
		fn = "QNameSuffixRule"
	case "NetmaskGroupRule":
		if len(call.Args) >= 1 {
			if v, ok := evalLiteral(call.Args[0], c.env); ok {
				if vals := toSlice(v); len(vals) > 0 {
					out := map[string]any{"type": "NetmaskGroup", "netmasks": vals}
					c.setPosArgs(call.Args[1:], out, "src", "quiet")
					return out, LevelSupported, ""
				}
			}
		}
	}
	def, ok := c.schema.SelectorsByLua[fn]
	if !ok {
		return nil, LevelUnsupported, fmt.Sprintf("Unsupported selector: %s()", fn)
	}
	out, unresolved := c.applyRuleDef(def, call)
	if unresolved != "" {
		return nil, LevelPartial, fmt.Sprintf("%s() references dynamic Lua variable %q", fn, unresolved)
	}
	return out, LevelSupported, ""
}

// convertAction translates a Lua query or response action call to YAML, validating logger and callback references.
func (c *converter) convertAction(expr ast.Expr, isResp bool) (map[string]any, Level, string) {
	call, ok := expr.(*ast.FuncCallExpr)
	if !ok {
		return nil, LevelUnsupported, "Non-declarative action expression"
	}
	fn, _, _ := callInfo(call)
	defs := c.schema.ActionsByLua
	if isResp {
		defs = c.schema.ResponseActionsByLua
	}
	def, ok := defs[fn]
	if !ok {
		return nil, LevelUnsupported, fmt.Sprintf("Unsupported action: %s()", fn)
	}
	out, unresolved := c.applyRuleDef(def, call)
	if unresolved != "" {
		return nil, LevelPartial, fmt.Sprintf("%s() references dynamic Lua variable %q", fn, unresolved)
	}
	if strings.HasPrefix(fn, "DnstapLog") || strings.HasPrefix(fn, "RemoteLog") {
		if ln, ok := out["logger_name"].(string); !ok || c.objects[ln] == "" {
			return nil, LevelPartial, fmt.Sprintf("%s() references dynamic Lua logger", fn)
		}
	}
	if strings.HasPrefix(fn, "Lua") {
		if _, embedded := out["function_code"]; embedded {
			return out, LevelSupported, ""
		}
		if _, hasFile := out["function_file"]; hasFile {
			return out, LevelPartial, fmt.Sprintf("Lua callback action %s()", fn)
		}
		return nil, LevelPartial, fmt.Sprintf("Lua callback action %s()", fn)
	}
	if (strings.HasPrefix(fn, "DnstapLog") && len(call.Args) >= 3 && !isNilExpr(call.Args[2])) ||
		(strings.HasPrefix(fn, "RemoteLog") && len(call.Args) >= 2 && !isNilExpr(call.Args[1])) {
		if _, embedded := out["alter_function_code"]; embedded {
			return out, LevelSupported, ""
		}
		return out, LevelPartial, fmt.Sprintf("%s() uses custom Lua alter callback", fn)
	}
	return out, LevelSupported, ""
}

// applyRuleDef maps positional Lua arguments and trailing option tables onto schema-defined YAML fields.
// If an argument is an unresolved runtime Lua variable (not a literal, known object, or callback),
// it returns the variable name so the caller keeps the rule in RemainingLua instead of emitting broken YAML.
func (c *converter) applyRuleDef(def RuleDef, call *ast.FuncCallExpr) (map[string]any, string) {
	out := map[string]any{"type": def.YAMLType}
	var params []ParamDef
	for _, p := range def.Parameters {
		if strings.HasSuffix(p.Name, "_function_code") || strings.HasSuffix(p.Name, "_function_file") || (def.YAMLType == "NetmaskGroup" && p.Name == "netmasks") {
			continue
		}
		params = append(params, p)
	}
	for i, arg := range call.Args {
		val := c.evalArg(arg)
		if val == nil && def.YAMLType == "SpoofSVC" && i == 0 {
			if svcs, ok := c.evalSVCList(arg); ok {
				val = svcs
			}
		}
		if val == nil {
			continue
		}
		// Lua options table (e.g. {serverID="..."}) merged generically against def.Parameters
		if mp, isMap := val.(map[string]any); isMap && (i >= len(params) || isScalarType(params[i].Type)) {
			for k, v := range mp {
				for _, p := range def.Parameters {
					if normKey(p.Name) == normKey(k) {
						out[p.Name] = coerce(p, v)
					}
				}
			}
			continue
		}
		if def.YAMLType == "RemoteLog" && i == 2 {
			if b, isBool := val.(bool); isBool {
				out["include_cname"] = b
				continue
			}
		}
		if i >= len(params) {
			break
		}
		p := params[i]
		if p.Name == "function_name" || strings.HasSuffix(p.Name, "_function_name") {
			fnStr, ok := val.(string)
			if !ok {
				continue
			}
			if code, exists := c.buildFuncCode(fnStr); exists {
				out[strings.TrimSuffix(p.Name, "_name")+"_code"] = code
			} else {
				out[p.Name] = fnStr
			}
			continue
		}
		if ident, isIdent := arg.(*ast.IdentExpr); isIdent {
			if _, inEnv := c.env[ident.Value]; !inEnv {
				if !strings.HasSuffix(p.Name, "_name") || c.objects[ident.Value] == "" {
					return nil, ident.Value
				}
			}
		}
		if def.YAMLType == "QType" && i == 0 {
			if n, isInt := val.(int); isInt {
				val = fmt.Sprintf("TYPE%d", n)
			}
		}
		out[p.Name] = coerce(p, val)
	}
	// dnsdist YAML requires an explicit value field for SetTag actions.
	if def.YAMLType == "SetTag" {
		if _, ok := out["value"]; !ok {
			out["value"] = ""
		}
	}
	return out, ""
}

// isNetmaskList reports whether every element is a valid IP address or CIDR prefix.
func isNetmaskList(vals []any) bool {
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		s, ok := v.(string)
		if !ok {
			return false
		}
		if net.ParseIP(s) == nil {
			if _, _, err := net.ParseCIDR(s); err != nil {
				return false
			}
		}
	}
	return true
}

func isScalarType(t string) bool {
	return t == "String" || t == "bool" || strings.HasPrefix(t, "u") || t == "f64"
}

func isNilExpr(expr ast.Expr) bool {
	_, ok := expr.(*ast.NilExpr)
	return ok
}

// convertLookupKey registers a KVS lookup key definition in key_value_stores.lookup_keys and returns its YAML name.
func (c *converter) convertLookupKey(expr ast.Expr) string {
	call, ok := expr.(*ast.FuncCallExpr)
	if !ok {
		return exprName(expr)
	}
	fn, _, _ := callInfo(call)
	lk := ensureMap(ensureMap(c.doc, "key_value_stores"), "lookup_keys")
	if fn == "KeyValueLookupKeyQName" {
		keyName := "qname-key"
		entry := map[string]any{"name": keyName}
		if len(call.Args) >= 1 {
			if v, ok := evalLiteral(call.Args[0], c.env); ok {
				if wf, ok := v.(bool); ok {
					if !wf {
						keyName = "qname-text-key"
						entry["name"] = keyName
					}
					entry["wire_format"] = wf
				}
			}
		}
		if !c.keys[keyName] {
			c.keys[keyName] = true
			appendList(lk, "qname_keys", entry)
		}
		return keyName
	}
	if fn == "KeyValueLookupKeySourceIP" {
		keyName := "source-ip-key"
		if !c.keys[keyName] {
			c.keys[keyName] = true
			appendList(lk, "source_ip_keys", map[string]any{"name": keyName})
		}
		return keyName
	}
	if fn == "KeyValueLookupKeySuffix" {
		keyName := "suffix-key"
		entry := map[string]any{"name": keyName}
		if len(call.Args) >= 1 {
			if v, ok := evalLiteral(call.Args[0], c.env); ok {
				entry["minimum_labels"] = v
			}
		}
		if len(call.Args) >= 2 {
			if v, ok := evalLiteral(call.Args[1], c.env); ok {
				entry["wire_format"] = v
			}
		}
		if !c.keys[keyName] {
			c.keys[keyName] = true
			appendList(lk, "suffix_keys", entry)
		}
		return keyName
	}
	if fn == "KeyValueLookupKeyTag" && len(call.Args) >= 1 {
		if v, ok := evalLiteral(call.Args[0], c.env); ok {
			if tag, ok := v.(string); ok {
				keyName := "tag-" + tag + "-key"
				if !c.keys[keyName] {
					c.keys[keyName] = true
					appendList(lk, "tag_keys", map[string]any{"name": keyName, "tag": tag})
				}
				return keyName
			}
		}
	}
	return fn
}
