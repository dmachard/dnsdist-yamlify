package yamlify

import (
	"strconv"
	"strings"

	"github.com/yuin/gopher-lua/ast"
)

// callInfo extracts the called function or method name, optional receiver, and method flag from a Lua call AST.
func callInfo(call *ast.FuncCallExpr) (name, recv string, isMethod bool) {
	if call.Method != "" {
		return call.Method, exprName(call.Receiver), true
	}
	switch fn := call.Func.(type) {
	case *ast.IdentExpr:
		return fn.Value, "", false
	case *ast.AttrGetExpr:
		r := exprName(fn.Object)
		if s, ok := fn.Key.(*ast.StringExpr); ok && r != "" {
			return r + "." + s.Value, r, false
		}
	}
	return "", "", false
}

// exprName resolves a dotted identifier expression (e.g. a.b.c) to its string form.
func exprName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.IdentExpr:
		return e.Value
	case *ast.AttrGetExpr:
		if s, ok := e.Key.(*ast.StringExpr); ok {
			if obj := exprName(e.Object); obj != "" {
				return obj + "." + s.Value
			}
		}
	}
	return ""
}

// evalMap evaluates expr as a static Lua key-value table.
func evalMap(expr ast.Expr, env map[string]any) (map[string]any, bool) {
	v, ok := evalLiteral(expr, env)
	if !ok {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok
}

// evalLiteral statically evaluates literal Lua expressions (scalars, string concat,
// known variables in env, and array/map tables). Returns ok=false for dynamic expressions.
func evalLiteral(expr ast.Expr, env map[string]any) (any, bool) {
	switch e := expr.(type) {
	case *ast.StringExpr:
		return e.Value, true
	case *ast.TrueExpr:
		return true, true
	case *ast.FalseExpr:
		return false, true
	case *ast.NilExpr:
		return nil, true
	case *ast.NumberExpr:
		base := 10
		if strings.HasPrefix(strings.ToLower(e.Value), "0x") {
			base = 0
		}
		if i, err := strconv.ParseInt(e.Value, base, 64); err == nil {
			return int(i), true
		}
		if f, err := strconv.ParseFloat(e.Value, 64); err == nil {
			return f, true
		}
	case *ast.UnaryMinusOpExpr:
		if v, ok := evalLiteral(e.Expr, env); ok {
			if n, ok := v.(int); ok {
				return -n, true
			}
			if n, ok := v.(float64); ok {
				return -n, true
			}
		}
	case *ast.StringConcatOpExpr:
		l, ok1 := evalLiteral(e.Lhs, env)
		r, ok2 := evalLiteral(e.Rhs, env)
		if ls, ok := l.(string); ok1 && ok2 && ok {
			if rs, ok := r.(string); ok {
				return ls + rs, true
			}
		}
	case *ast.IdentExpr:
		v, ok := env[e.Value]
		return v, ok
	case *ast.TableExpr:
		if len(e.Fields) == 0 {
			return map[string]any{}, true
		}
		if e.Fields[0].Key == nil {
			arr := make([]any, 0, len(e.Fields))
			for _, f := range e.Fields {
				v, ok := evalLiteral(f.Value, env)
				if f.Key != nil || !ok {
					return nil, false
				}
				arr = append(arr, v)
			}
			return arr, true
		}
		m := make(map[string]any, len(e.Fields))
		for _, f := range e.Fields {
			k, ok1 := evalLiteral(f.Key, env)
			v, ok2 := evalLiteral(f.Value, env)
			ks, ok3 := k.(string)
			if !ok1 || !ok2 || !ok3 {
				return nil, false
			}
			m[ks] = v
		}
		return m, true
	}
	return nil, false
}

// isDynamic reports whether fn invokes runtime Lua/OS APIs that cannot be translated to static YAML.
func isDynamic(fn string) bool {
	for _, p := range []string{"io.", "os.", "ffi.", "package.", "debug."} {
		if strings.HasPrefix(fn, p) {
			return true
		}
	}
	return fn == "require" || fn == "dofile" || fn == "loadfile" || fn == "loadstring" || fn == "load"
}
