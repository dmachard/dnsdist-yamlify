// Package yamlify parses PowerDNS dnsdist Lua configurations and converts them to YAML 2.x.
package yamlify

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/yuin/gopher-lua/ast"
	"github.com/yuin/gopher-lua/parse"
	"gopkg.in/yaml.v3"
)

// Status summarizes overall YAML compatibility for a configuration file.
type Status string

// Level classifies how well a single Lua statement maps to YAML.
type Level string

const (
	StatusPass       Status = "PASS"
	StatusPartial    Status = "PARTIAL"
	StatusFail       Status = "FAIL"
	LevelSupported   Level  = "SUPPORTED"
	LevelPartial     Level  = "PARTIAL"
	LevelUnsupported Level  = "UNSUPPORTED"
)

// StatementResult records the conversion outcome of one top-level Lua statement.
type StatementResult struct {
	Line   int
	Kind   string
	Name   string
	Level  Level
	Reason string
}

// Report aggregates statement-level conversion metrics and compatibility issues.
type Report struct {
	File, Version                          string
	Total, Supported, Partial, Unsupported int
	CompatibilityPct                       int
	Status                                 Status
	Statements, Issues                     []StatementResult
	snippets                               map[int]string
}

// FormatIssue formats a single issue line, appending its Lua snippet when available.
func (r *Report) FormatIssue(iss StatementResult) string {
	if s := r.snippets[iss.Line]; s != "" {
		return fmt.Sprintf("  - [%s] %s (line %d): %s\n", iss.Level, iss.Reason, iss.Line, s)
	}
	return fmt.Sprintf("  - [%s] %s (line %d)\n", iss.Level, iss.Reason, iss.Line)
}

// FormatText renders the compatibility report as human-readable text.
func (r *Report) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "dnsdist-yamlify compatibility report\n\nFile: %s\ndnsdist version: %s\n\n", r.File, r.Version)
	fmt.Fprintf(&b, "Statements analyzed: %8d\nSupported:           %8d\nPartially supported: %8d\nUnsupported:         %8d\n\n",
		r.Total, r.Supported, r.Partial, r.Unsupported)
	fmt.Fprintf(&b, "Compatibility:       %7d%%\n\nStatus: %s\n", r.CompatibilityPct, r.Status)
	if len(r.Issues) > 0 {
		fmt.Fprintln(&b, "\nUnsupported / partial features:")
		for _, iss := range r.Issues {
			b.WriteString(r.FormatIssue(iss))
		}
	}
	return b.String()
}

// Result holds the generated YAML, any companion Lua kept for hybrid mode,
// the raw document map, and the compatibility report.
type Result struct {
	YAML         string
	RemainingLua string
	Doc          map[string]any
	Report       *Report
}

var (
	bindProtos = map[string]struct {
		proto string
		tls   bool
	}{
		"setLocal": {"Do53", false}, "addLocal": {"Do53", false},
		"addTLSLocal": {"DoT", true}, "addDOQLocal": {"DoQ", true},
		"addDOH3Local": {"DoH3", true}, "addDOHLocal": {"DoH", true},
		"addDNSCryptBind": {"DNSCrypt", false},
	}
	ruleSections = map[string]struct {
		sec  string
		resp bool
	}{
		"addAction": {"query_rules", false}, "addResponseAction": {"response_rules", true},
		"addCacheHitResponseAction":      {"cache_hit_response_rules", true},
		"addCacheInsertedResponseAction": {"cache_inserted_response_rules", true},
		"addCacheMissAction":             {"cache_miss_rules", false},
	}
)

// ConvertFile reads a local file or HTTP(S) URL and converts its Lua content to YAML.
func ConvertFile(path string, schema *Schema) (*Result, error) {
	data, err := readInput(path)
	if err != nil {
		return nil, err
	}
	return ConvertString(string(data), path, schema)
}

// readInput loads Lua source from disk or fetches it over HTTP(S).
func readInput(path string) ([]byte, error) {
	if !strings.HasPrefix(path, "http://") && !strings.HasPrefix(path, "https://") {
		return os.ReadFile(path)
	}
	url := toRawURL(path)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

// toRawURL rewrites GitHub /blob/ web URLs to raw.githubusercontent.com URLs.
func toRawURL(u string) string {
	const gh = "https://github.com/"
	if strings.HasPrefix(u, gh) && strings.Contains(u, "/blob/") {
		rest := strings.TrimPrefix(u, gh)
		return "https://raw.githubusercontent.com/" + strings.Replace(rest, "/blob/", "/", 1)
	}
	return u
}

// ConvertString parses Lua source and converts supported statements into dnsdist YAML 2.x.
// Unsupported or partial statements are preserved in Result.RemainingLua for hybrid loading.
func ConvertString(src, name string, schema *Schema) (*Result, error) {
	stmts, err := parse.Parse(strings.NewReader(src), name)
	if err != nil {
		return nil, fmt.Errorf("parse lua %s: %w", name, err)
	}
	c := &converter{
		schema: schema, doc: map[string]any{}, env: map[string]any{},
		objects: map[string]string{}, nmgs: map[string]map[string]any{},
		dbrgs: map[string]map[string]any{}, smns: map[string]*smnState{}, dnsSets: map[string]*smnState{}, bpfs: map[string]map[string]any{},
		pools: map[string]map[string]any{}, keys: map[string]bool{},
		lines: strings.Split(src, "\n"), funcs: map[string]string{}, usedFuncs: map[string]bool{},
		varSnippets: map[string][]string{},
		secComments: map[string]string{}, itemComments: map[string]map[int]string{},
	}
	rep := &Report{File: name, Version: schema.Version, Total: len(stmts), snippets: map[int]string{}}

	for _, stmt := range stmts {
		c.curComment = leadingComment(c.lines, stmt.Line())
		c.curStmtSrc = extractStmtSource(c.lines, stmt)
		beforeKeys := mapKeys(c.doc)
		beforeLens := listLens(c.doc)
		res := c.handleStmt(stmt)
		if res.Level != LevelSupported && c.curStmtSrc != "" {
			refs := map[string]bool{}
			collectLuaIdents(c.curStmtSrc, refs)
			for id := range refs {
				if smn, ok := c.smns[id]; ok {
					smn.static = false
				}
				if ds, ok := c.dnsSets[id]; ok {
					ds.static = false
				}
			}
		}
		rep.Statements = append(rep.Statements, res)
		c.recordComment(beforeKeys, beforeLens)
	}

	// Mark custom Lua functions as supported only if they were actually embedded in YAML function_code.
	keep := make([]bool, len(stmts))
	needed := map[string]bool{}
	for i := range rep.Statements {
		st := &rep.Statements[i]
		if st.Level == LevelUnsupported && st.Reason == "Custom Lua function" && c.usedFuncs[st.Name] {
			st.Level = LevelSupported
			st.Reason = ""
		}
		switch st.Level {
		case LevelSupported:
			rep.Supported++
		case LevelPartial:
			rep.snippets[st.Line] = lineSnippet(c.lines, st.Line, 60)
			rep.Partial++
			rep.Issues = append(rep.Issues, *st)
		case LevelUnsupported:
			rep.snippets[st.Line] = lineSnippet(c.lines, st.Line, 60)
			rep.Unsupported++
			rep.Issues = append(rep.Issues, *st)
		}
		if st.Level != LevelSupported {
			keep[i] = true
			if blk := extractStmtSource(c.lines, stmts[i]); blk != "" {
				collectLuaIdents(blk, needed)
			}
		}
	}

	// Retain variable assignments and mutating method calls (and their transitive deps) referenced by remaining Lua.
	for i := len(stmts) - 1; i >= 0; i-- {
		if keep[i] {
			continue
		}
		st := &rep.Statements[i]
		recv := ""
		if idx := strings.IndexByte(st.Name, ':'); idx > 0 {
			recv = st.Name[:idx]
		}
		if ((st.Kind == "LocalAssign" || st.Kind == "Assign") && st.Name != "" && needed[st.Name]) ||
			(st.Kind == "FuncCall" && recv != "" && needed[recv]) {
			keep[i] = true
			if blk := extractStmtSource(c.lines, stmts[i]); blk != "" {
				collectLuaIdents(blk, needed)
			}
		}
	}

	var remBlocks []string
	needsEnableLua := false
	for i := range rep.Statements {
		if !keep[i] {
			continue
		}
		if blk := extractStmtSource(c.lines, stmts[i]); blk != "" {
			remBlocks = append(remBlocks, blk)
			if rep.Statements[i].Kind != "FuncDef" {
				needsEnableLua = true
			}
		}
	}

	remainingLua := ""
	if len(remBlocks) > 0 {
		var lb strings.Builder
		if needsEnableLua {
			lb.WriteString("enableLuaConfiguration()\n\n")
		}
		for i, blk := range remBlocks {
			if i > 0 {
				trimmed := strings.TrimSpace(blk)
				if strings.HasPrefix(trimmed, "--") || strings.Contains(remBlocks[i-1], "\n") || strings.Contains(blk, "\n") {
					lb.WriteString("\n\n")
				} else {
					lb.WriteByte('\n')
				}
			}
			lb.WriteString(blk)
		}
		lb.WriteString("\n")
		remainingLua = lb.String()
	}

	if rep.Total == 0 {
		rep.CompatibilityPct, rep.Status = 100, StatusPass
	} else {
		rep.CompatibilityPct = (rep.Supported * 100) / rep.Total
		switch {
		case rep.Unsupported == 0 && rep.Partial == 0:
			rep.Status = StatusPass
		case rep.Supported > 0 || rep.Partial > 0:
			rep.Status = StatusPartial
		default:
			rep.Status = StatusFail
		}
	}

	var buf bytes.Buffer
	if len(c.doc) > 0 {
		var root yaml.Node
		if err := root.Encode(c.doc); err != nil {
			return nil, err
		}
		applyYAMLComments(&root, c.secComments, c.itemComments)
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(&root); err != nil {
			return nil, err
		}
		_ = enc.Close()
	}
	return &Result{YAML: spaceTopLevelSections(buf.String()), RemainingLua: remainingLua, Doc: c.doc, Report: rep}, nil
}

// spaceTopLevelSections inserts a blank line between top-level YAML keys for readability.
func spaceTopLevelSections(s string) string {
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines)+8)
	for i, l := range lines {
		if i > 0 && l != "" && l[0] != ' ' && l[0] != '\t' && l[0] != '-' {
			prev := lines[i-1]
			if prev != "" && !strings.HasPrefix(prev, "#") {
				out = append(out, "")
			}
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

func lineSnippet(lines []string, line, maxLen int) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	s := strings.TrimSpace(lines[line-1])
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

// extractStmtSource slices the original Lua source lines (plus leading comments) for a statement.
func extractStmtSource(lines []string, stmt ast.Stmt) string {
	start, end := stmt.Line(), stmt.LastLine()
	if s, ok := stmt.(*ast.FuncDefStmt); ok && s.Func.LastLine() > end {
		end = s.Func.LastLine()
	}
	if end < start {
		end = start
	}
	// gopher-lua does not populate LastLine for FuncCallStmt/AssignStmt/LocalAssignStmt;
	// extend end while (), {}, [] delimiters remain open.
	if end == start {
		end = balancedStmtEnd(lines, start)
	}
	if start < 1 || end > len(lines) {
		return ""
	}
	// Include contiguous -- comment lines directly above the statement.
	for start > 1 && strings.HasPrefix(strings.TrimSpace(lines[start-2]), "--") {
		start--
	}
	return strings.Join(lines[start-1:end], "\n")
}

// balancedStmtEnd scans forward from 1-based start line until (), {}, [] nesting returns to 0.
func balancedStmtEnd(lines []string, start int) int {
	if start < 1 || start > len(lines) {
		return start
	}
	depth := 0
	var quote byte
	for idx := start - 1; idx < len(lines); idx++ {
		line := lines[idx]
		for i := 0; i < len(line); i++ {
			ch := line[i]
			if quote != 0 {
				if ch == '\\' {
					i++
					continue
				}
				if ch == quote {
					quote = 0
				}
				continue
			}
			if ch == '-' && i+1 < len(line) && line[i+1] == '-' {
				break
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				continue
			}
			switch ch {
			case '(', '{', '[':
				depth++
			case ')', '}', ']':
				if depth > 0 {
					depth--
				}
			}
		}
		if depth == 0 && quote == 0 {
			return idx + 1
		}
	}
	return len(lines)
}

// collectLuaIdents records identifier tokens in Lua source, ignoring comments and string literals.
func collectLuaIdents(src string, dst map[string]bool) {
	var quote byte
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '-' && i+1 < len(src) && src[i+1] == '-' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if isIdentStart(ch) {
			j := i + 1
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			dst[src[i:j]] = true
			i = j - 1
		}
	}
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

// leadingComment collects contiguous Lua -- comment lines immediately preceding stmtLine.
func leadingComment(lines []string, stmtLine int) string {
	if stmtLine <= 1 || stmtLine > len(lines) {
		return ""
	}
	var out []string
	for i := stmtLine - 2; i >= 0; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(trimmed, "--") {
			break
		}
		text := strings.TrimSpace(strings.TrimLeft(trimmed, "-"))
		if text != "" {
			out = append([]string{text}, out...)
		}
	}
	return strings.Join(out, "\n")
}

func mapKeys(m map[string]any) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

func listLens(m map[string]any) map[string]int {
	out := map[string]int{}
	for k, v := range m {
		if s, ok := v.([]any); ok {
			out[k] = len(s)
		}
	}
	return out
}

// recordComment attaches the current Lua comment to whichever YAML section or list item was just added.
func (c *converter) recordComment(beforeKeys map[string]bool, beforeLens map[string]int) {
	if c.curComment == "" {
		return
	}
	// First check if a brand-new top-level section was created.
	for k := range c.doc {
		if !beforeKeys[k] {
			if _, exists := c.secComments[k]; !exists {
				c.secComments[k] = c.curComment
				return
			}
		}
	}
	// Otherwise check if an item was appended to an existing list (e.g. a second query_rule or backend).
	for k, v := range c.doc {
		if s, ok := v.([]any); ok && len(s) > beforeLens[k] {
			if c.itemComments[k] == nil {
				c.itemComments[k] = map[int]string{}
			}
			c.itemComments[k][beforeLens[k]] = c.curComment
			return
		}
	}
}

// applyYAMLComments injects preserved Lua comments as HeadComments on YAML mapping and sequence nodes.
func applyYAMLComments(root *yaml.Node, secComments map[string]string, itemComments map[string]map[int]string) {
	if root.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode, vNode := root.Content[i], root.Content[i+1]
		if c, ok := secComments[kNode.Value]; ok {
			kNode.HeadComment = c
		}
		if ic, ok := itemComments[kNode.Value]; ok && vNode.Kind == yaml.SequenceNode {
			for idx, c := range ic {
				if idx >= 0 && idx < len(vNode.Content) {
					vNode.Content[idx].HeadComment = c
				}
			}
		}
	}
}

// smnState tracks a SuffixMatchNode variable's suffixes and whether all additions are static.
type smnState struct {
	suffixes []any
	static   bool
}

// converter holds mutable state while walking top-level Lua statements.
type converter struct {
	schema       *Schema
	doc, env     map[string]any
	objects      map[string]string
	nmgs, pools  map[string]map[string]any
	dbrgs        map[string]map[string]any
	smns         map[string]*smnState
	dnsSets      map[string]*smnState
	bpfs         map[string]map[string]any
	keys         map[string]bool
	lines        []string
	funcs        map[string]string
	funcOrder    []string
	usedFuncs    map[string]bool
	varOrder     []string
	varSnippets  map[string][]string
	curStmtSrc   string
	curComment   string
	secComments  map[string]string
	itemComments map[string]map[int]string
}

func (c *converter) saveFunc(name string, startLine, endLine int) {
	if name == "" || startLine < 1 || endLine < startLine || endLine > len(c.lines) {
		return
	}
	cleaned := make([]string, 0, endLine-startLine+1)
	for _, l := range c.lines[startLine-1 : endLine] {
		cleaned = append(cleaned, strings.TrimRight(l, " \t\r"))
	}
	code := strings.TrimPrefix(strings.TrimSpace(strings.Join(cleaned, "\n")), "local ")
	if _, exists := c.funcs[name]; !exists {
		c.funcOrder = append(c.funcOrder, name)
	}
	c.funcs[name] = code + "\n"
}

func containsIdent(src, ident string) bool {
	isIdent := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
	}
	for off := 0; ; {
		idx := strings.Index(src[off:], ident)
		if idx < 0 {
			return false
		}
		start := off + idx
		end := start + len(ident)
		leftOK := start == 0 || !isIdent(src[start-1])
		rightOK := end == len(src) || !isIdent(src[end])
		if leftOK && rightOK {
			return true
		}
		off = start + 1
	}
}

func (c *converter) funcDeps(fnName string) []string {
	visited := map[string]bool{fnName: true}
	var order []string
	var visit func(cur string)
	visit = func(cur string) {
		code := c.funcs[cur]
		for _, cand := range c.funcOrder {
			if visited[cand] || cand == cur {
				continue
			}
			if containsIdent(code, cand) {
				visited[cand] = true
				visit(cand)
				order = append(order, cand)
			}
		}
	}
	visit(fnName)
	return order
}

func (c *converter) recordVarSnippet(name string) {
	if name == "" || c.curStmtSrc == "" {
		return
	}
	if _, exists := c.varSnippets[name]; !exists {
		c.varOrder = append(c.varOrder, name)
	}
	c.varSnippets[name] = append(c.varSnippets[name], c.curStmtSrc)
}

func (c *converter) buildFuncCode(fnName string) (string, bool) {
	mainCode, ok := c.funcs[fnName]
	if !ok {
		return "", false
	}
	deps := c.funcDeps(fnName)
	needed := map[string]bool{}
	for _, dep := range deps {
		collectLuaIdents(c.funcs[dep], needed)
	}
	collectLuaIdents(mainCode, needed)
	for id := range needed {
		if c.objects[id] == "TimedIPSetRule" {
			return "", false
		}
	}

	includeVar := map[string]bool{}
	for i := len(c.varOrder) - 1; i >= 0; i-- {
		v := c.varOrder[i]
		if !needed[v] || c.funcs[v] != "" {
			continue
		}
		includeVar[v] = true
		for _, snip := range c.varSnippets[v] {
			collectLuaIdents(snip, needed)
		}
	}

	var b strings.Builder
	for _, v := range c.varOrder {
		if !includeVar[v] {
			continue
		}
		for _, snip := range c.varSnippets[v] {
			b.WriteString(snip)
			b.WriteByte('\n')
		}
	}
	for _, dep := range deps {
		b.WriteString(c.funcs[dep])
	}
	b.WriteString(mainCode)
	b.WriteString("return ")
	b.WriteString(fnName)
	b.WriteString("\n")
	return b.String(), true
}

func (c *converter) markFuncUsed(fnName string) {
	if _, ok := c.funcs[fnName]; !ok {
		return
	}
	c.usedFuncs[fnName] = true
	for _, dep := range c.funcDeps(fnName) {
		c.usedFuncs[dep] = true
	}
}

// handleStmt dispatches a single top-level Lua AST statement.
func (c *converter) handleStmt(stmt ast.Stmt) StatementResult {
	line := stmt.Line()
	switch s := stmt.(type) {
	case *ast.FuncDefStmt:
		name := exprName(s.Name.Func)
		c.saveFunc(name, line, s.Func.LastLine())
		return StatementResult{line, "FuncDef", name, LevelUnsupported, "Custom Lua function"}
	case *ast.IfStmt:
		return StatementResult{line, "If", "", LevelUnsupported, "Unsupported conditional"}
	case *ast.NumberForStmt, *ast.GenericForStmt, *ast.WhileStmt, *ast.RepeatStmt:
		return StatementResult{line, "Loop", "", LevelUnsupported, "Unsupported loop"}
	case *ast.AssignStmt:
		return c.handleAssign(line, "Assign", s.Lhs, s.Rhs)
	case *ast.LocalAssignStmt:
		lhs := make([]ast.Expr, len(s.Names))
		for i, n := range s.Names {
			lhs[i] = &ast.IdentExpr{Value: n}
		}
		return c.handleAssign(line, "LocalAssign", lhs, s.Exprs)
	case *ast.FuncCallStmt:
		if call, ok := s.Expr.(*ast.FuncCallExpr); ok {
			return c.handleCall(line, call)
		}
	}
	return StatementResult{line, "Other", "", LevelUnsupported, "Unsupported Lua construct"}
}

// handleAssign evaluates literal variable bindings, records custom Lua functions,
// and translates dnsdist object constructors (loggers, caches, NMGs, KVS, TimedIPSetRule).
func (c *converter) handleAssign(line int, kind string, lhs, rhs []ast.Expr) StatementResult {
	if len(lhs) != 1 || len(rhs) != 1 {
		return StatementResult{line, kind, "", LevelUnsupported, "Multi-variable assignment not supported"}
	}
	ident, isIdent := lhs[0].(*ast.IdentExpr)
	if !isIdent {
		return StatementResult{line, kind, exprName(lhs[0]), LevelUnsupported, "Table field assignment"}
	}
	name := ident.Value
	if v, ok := evalLiteral(rhs[0], c.env); ok {
		c.env[name] = v
		c.recordVarSnippet(name)
		return StatementResult{line, kind, name, LevelSupported, ""}
	}
	if _, isTbl := rhs[0].(*ast.TableExpr); isTbl {
		if svcs, ok := c.evalSVCList(rhs[0]); ok {
			c.env[name] = svcs
			c.recordVarSnippet(name)
			return StatementResult{line, kind, name, LevelSupported, ""}
		}
	}
	if fnExpr, ok := rhs[0].(*ast.FunctionExpr); ok {
		c.saveFunc(name, line, fnExpr.LastLine())
		return StatementResult{line, kind, name, LevelUnsupported, "Custom Lua function"}
	}
	call, ok := rhs[0].(*ast.FuncCallExpr)
	if !ok {
		return StatementResult{line, kind, name, LevelUnsupported, "Dynamic variable assignment"}
	}
	fn, _, _ := callInfo(call)
	if isDynamic(fn) {
		return StatementResult{line, kind, fn, LevelUnsupported, "Dynamic execution"}
	}

	switch fn {
	case "newFrameStreamTcpLogger", "newFrameStreamUnixLogger":
		tr := "tcp"
		if fn == "newFrameStreamUnixLogger" {
			tr = "unix"
		}
		e := map[string]any{"name": name, "transport": tr}
		c.setPosArgs(call.Args, e, "address")
		if _, hasAddr := e["address"]; !hasAddr {
			return StatementResult{line, kind, fn, LevelPartial, fn + "() has dynamic or missing address"}
		}
		if len(call.Args) >= 2 {
			c.mergeOpts("dnstap_logger", call.Args[1], e)
		}
		appendList(ensureMap(c.doc, "remote_logging"), "dnstap_loggers", e)
	case "newRemoteLogger":
		e := map[string]any{"name": name}
		c.setPosArgs(call.Args, e, "address", "timeout", "max_queued_entries", "reconnect_wait_time")
		if _, hasAddr := e["address"]; !hasAddr {
			return StatementResult{line, kind, fn, LevelPartial, fn + "() has dynamic or missing address"}
		}
		appendList(ensureMap(c.doc, "remote_logging"), "protobuf_loggers", e)
	case "newCDBKVStore":
		e := map[string]any{"name": name}
		c.setPosArgs(call.Args, e, "file_name", "refresh_delay")
		appendList(ensureMap(c.doc, "key_value_stores"), "cdb", e)
	case "newLMDBKVStore":
		e := map[string]any{"name": name}
		c.setPosArgs(call.Args, e, "file_name", "database_name", "no_lock")
		appendList(ensureMap(c.doc, "key_value_stores"), "lmdb", e)
	case "newMMDB":
		e := map[string]any{"name": name}
		c.setPosArgs(call.Args, e, "file_name", "mmap")
		appendList(c.doc, "mmdbs", e)
	case "newMMDBKVStore":
		e := map[string]any{"name": name}
		if len(call.Args) >= 1 {
			if mmdbName := exprName(call.Args[0]); mmdbName != "" && c.objects[mmdbName] == "newMMDB" {
				e["mmdb"] = mmdbName
			} else if v, ok := evalLiteral(call.Args[0], c.env); ok {
				e["mmdb"] = v
			}
		}
		if len(call.Args) >= 2 {
			if v, ok := evalLiteral(call.Args[1], c.env); ok {
				if s, ok := v.(string); ok {
					e["query_param"] = s
				} else if arr, ok := v.([]any); ok {
					e["query_params"] = arr
				}
			}
		}
		appendList(ensureMap(c.doc, "key_value_stores"), "mmdb", e)
	case "newOtlpLogger":
		e := map[string]any{"name": name}
		c.setPosArgs(call.Args, e, "address")
		if _, hasAddr := e["address"]; !hasAddr {
			return StatementResult{line, kind, fn, LevelPartial, fn + "() has dynamic or missing address"}
		}
		if len(call.Args) >= 2 {
			c.mergeOpts("otlp_logger", call.Args[1], e)
		}
		appendList(ensureMap(c.doc, "remote_logging"), "otlp_loggers", e)
	case "newXsk":
		e := map[string]any{"name": name}
		c.setPosArgs(call.Args, e, "interface", "queues", "frames", "map_path")
		appendList(c.doc, "xsk", e)
	case "newDOHResponseMapEntry":
		e := map[string]any{}
		c.setPosArgs(call.Args, e, "expression", "status", "content")
		if len(call.Args) >= 4 {
			if hdrs, ok := evalMap(call.Args[3], c.env); ok {
				var list []any
				for k, v := range hdrs {
					list = append(list, map[string]any{"key": k, "value": fmt.Sprintf("%v", v)})
				}
				e["headers"] = list
			}
		}
		c.env[name] = e
	case "newDNSNameSet":
		c.dnsSets[name] = &smnState{static: true}
	case "newPacketCache":
		e := map[string]any{"name": name}
		c.setPosArgs(call.Args, e, "size")
		if len(call.Args) >= 2 {
			c.mergeOpts("packet_cache", call.Args[1], e)
		}
		appendList(c.doc, "packet_caches", e)
	case "newNMG":
		e := map[string]any{"name": name, "netmasks": []any{}}
		appendList(c.doc, "netmask_groups", e)
		c.nmgs[name] = e
	case "TimedIPSetRule":
		appendList(c.doc, "timed_ip_sets", map[string]any{"name": name})
	case "dynBlockRulesGroup":
		e := map[string]any{"name": name, "rules": []any{}}
		appendList(c.doc, "dynamic_rules", e)
		c.dbrgs[name] = e
	case "newSuffixMatchNode", "makeSuffixMatchNode":
		c.smns[name] = &smnState{static: true}
	case "newBPFFilter":
		e, ok := c.convertBPFFilter(call)
		if !ok {
			return StatementResult{line, kind, fn, LevelPartial, fn + "() has dynamic arguments"}
		}
		c.bpfs[name] = e
	case "newSVCRecordParameters":
		e, ok := c.evalSVCRecordParameters(call)
		if !ok {
			return StatementResult{line, kind, fn, LevelPartial, fn + "() has dynamic arguments"}
		}
		c.env[name] = e
	default:
		return StatementResult{line, kind, fn, LevelUnsupported, fmt.Sprintf("Unsupported assignment from %s()", fn)}
	}
	c.objects[name] = fn
	c.recordVarSnippet(name)
	return StatementResult{line, kind, name, LevelSupported, ""}
}

// handleCall translates standalone dnsdist Lua function and method calls into YAML sections.
func (c *converter) handleCall(line int, call *ast.FuncCallExpr) StatementResult {
	fn, recv, isMethod := callInfo(call)
	if isDynamic(fn) {
		return StatementResult{line, "FuncCall", fn, LevelUnsupported, "Dynamic execution"}
	}
	if isMethod {
		if c.objects[recv] == "newNMG" && (fn == "addMask" || fn == "addMasks") && len(call.Args) >= 1 {
			for _, m := range c.evalSlice(call.Args[0]) {
				appendList(c.nmgs[recv], "netmasks", m)
			}
			c.recordVarSnippet(recv)
			return StatementResult{line, "FuncCall", recv + ":" + fn, LevelSupported, ""}
		}
		if c.objects[recv] == "newBPFFilter" && fn == "attachToAllBinds" {
			if bpfCfg, ok := c.bpfs[recv]; ok {
				c.doc["ebpf"] = bpfCfg
				c.recordVarSnippet(recv)
				return StatementResult{line, "FuncCall", recv + ":" + fn, LevelSupported, ""}
			}
		}
		if c.objects[recv] == "dynBlockRulesGroup" {
			if lvl, reason := c.convertDBRGMethod(recv, fn, call); lvl != LevelUnsupported {
				if lvl == LevelSupported {
					c.recordVarSnippet(recv)
				}
				return StatementResult{line, "FuncCall", recv + ":" + fn, lvl, reason}
			}
		}
		if (c.objects[recv] == "newSuffixMatchNode" || c.objects[recv] == "makeSuffixMatchNode") && fn == "add" && len(call.Args) >= 1 {
			if c.addNameSet(c.smns[recv], call.Args[0]) {
				c.recordVarSnippet(recv)
				return StatementResult{line, "FuncCall", recv + ":" + fn, LevelSupported, ""}
			}
			return StatementResult{line, "FuncCall", recv + ":" + fn, LevelPartial, recv + ":add() has dynamic argument"}
		}
		if c.objects[recv] == "newDNSNameSet" && fn == "add" && len(call.Args) >= 1 {
			if c.addNameSet(c.dnsSets[recv], call.Args[0]) {
				c.recordVarSnippet(recv)
				return StatementResult{line, "FuncCall", recv + ":" + fn, LevelSupported, ""}
			}
			return StatementResult{line, "FuncCall", recv + ":" + fn, LevelPartial, recv + ":add() has dynamic argument"}
		}
		if rc, ok := call.Receiver.(*ast.FuncCallExpr); ok {
			if rn, _, _ := callInfo(rc); rn == "getPool" && fn == "setCache" && len(rc.Args) >= 1 && len(call.Args) >= 1 {
				if pn, ok := evalLiteral(rc.Args[0], c.env); ok {
					pcName := exprName(call.Args[0])
					if ps, ok := pn.(string); ok && pcName != "" && c.objects[pcName] == "newPacketCache" {
						c.ensurePool(ps)["packet_cache"] = pcName
						return StatementResult{line, "FuncCall", "getPool:setCache", LevelSupported, ""}
					}
				}
			}
		}
		return StatementResult{line, "FuncCall", fn, LevelUnsupported, fmt.Sprintf("Unsupported method call :%s()", fn)}
	}

	if bp, ok := bindProtos[fn]; ok {
		if !c.convertBind(fn, bp.proto, bp.tls, call) {
			return StatementResult{line, "FuncCall", fn, LevelPartial, fn + "() has dynamic or missing address"}
		}
		return StatementResult{line, "FuncCall", fn, LevelSupported, ""}
	}
	if rs, ok := ruleSections[fn]; ok {
		return c.handleRule(line, fn, rs.sec, rs.resp, call)
	}

	switch fn {
	case "setACL":
		if len(call.Args) >= 1 {
			v, ok := evalLiteral(call.Args[0], c.env)
			if !ok {
				return StatementResult{line, "FuncCall", fn, LevelPartial, "setACL() has non-literal argument"}
			}
			c.doc["acl"] = toSlice(v)
		}
	case "addACL":
		if len(call.Args) >= 1 {
			v, ok := evalLiteral(call.Args[0], c.env)
			if !ok {
				return StatementResult{line, "FuncCall", fn, LevelPartial, "addACL() has non-literal argument"}
			}
			if _, exists := c.doc["acl"]; !exists {
				// dnsdist addACL() appends to the built-in default ACL, whereas YAML acl replaces it.
				c.doc["acl"] = []any{
					"127.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
					"192.168.0.0/16", "172.16.0.0/12", "::1/128", "fc00::/7", "fe80::/10",
				}
			}
			for _, item := range toSlice(v) {
				appendList(c.doc, "acl", item)
			}
		}
	case "newServer":
		if lvl, reason := c.convertBackend(call); lvl != LevelSupported {
			return StatementResult{line, "FuncCall", fn, lvl, reason}
		}
	case "webserver":
		if len(call.Args) >= 1 {
			ws := ensureMap(c.doc, "webserver")
			if v, ok := evalLiteral(call.Args[0], c.env); ok {
				appendList(ws, "listen_addresses", v)
			}
			c.setPosArgs(call.Args[1:], ws, "password", "api_key")
		}
	case "setWebserverConfig":
		if len(call.Args) >= 1 {
			c.mergeOpts("webserver", call.Args[0], ensureMap(c.doc, "webserver"))
		}
	case "controlSocket":
		c.setPosArgs(call.Args, ensureMap(c.doc, "console"), "listen_address")
	case "setKey":
		c.setPosArgs(call.Args, ensureMap(c.doc, "console"), "key")
	case "setConsoleACL", "addConsoleACL":
		if len(call.Args) >= 1 {
			con := ensureMap(c.doc, "console")
			if fn == "setConsoleACL" {
				con["acl"] = c.evalSlice(call.Args[0])
			} else {
				for _, v := range c.evalSlice(call.Args[0]) {
					appendList(con, "acl", v)
				}
			}
		}
	case "setProxyProtocolACL":
		if len(call.Args) >= 1 {
			ensureMap(c.doc, "proxy_protocol")["acl"] = c.evalSlice(call.Args[0])
		}
	case "setServerPolicy":
		if len(call.Args) >= 1 {
			pol := exprName(call.Args[0])
			if v, ok := evalLiteral(call.Args[0], c.env); ok {
				if s, ok := v.(string); ok {
					pol = s
				}
			}
			if pol == "" {
				return StatementResult{line, "FuncCall", fn, LevelPartial, "setServerPolicy() has dynamic policy"}
			}
			ensureMap(c.doc, "load_balancing_policies")["default_policy"] = pol
		}
	case "setPoolServerPolicy":
		if len(call.Args) >= 2 {
			pol := exprName(call.Args[0])
			if v, ok := evalLiteral(call.Args[0], c.env); ok {
				if s, ok := v.(string); ok {
					pol = s
				}
			}
			if v, ok := evalLiteral(call.Args[1], c.env); ok {
				if ps, ok := v.(string); ok && pol != "" {
					c.ensurePool(ps)["policy"] = pol
				}
			}
		}
	case "setDefaultBPFFilter":
		if len(call.Args) != 1 {
			return StatementResult{line, "FuncCall", fn, LevelPartial, "setDefaultBPFFilter() requires 1 argument"}
		}
		bpfName := exprName(call.Args[0])
		bpfCfg, ok := c.bpfs[bpfName]
		if !ok {
			return StatementResult{line, "FuncCall", fn, LevelPartial, "setDefaultBPFFilter() references dynamic BPFFilter"}
		}
		c.doc["ebpf"] = bpfCfg
	case "carbonServer":
		e := map[string]any{}
		c.setPosArgs(call.Args, e, "address", "name", "interval", "namespace", "instance")
		if _, hasAddr := e["address"]; !hasAddr {
			return StatementResult{line, "FuncCall", fn, LevelPartial, "carbonServer() has dynamic or missing address"}
		}
		appendList(ensureMap(c.doc, "metrics"), "carbon", e)
	case "setStructuredLogging":
		sl := ensureMap(ensureMap(c.doc, "logging"), "structured")
		c.setPosArgs(call.Args, sl, "enabled")
		if len(call.Args) >= 2 {
			c.mergeOpts("structured_logging", call.Args[1], sl)
		}
	case "newServerPolicy", "setServerPolicyLua", "setServerPolicyLuaFFI", "setServerPolicyLuaFFIPerThread",
		"setPoolServerPolicyLua", "setPoolServerPolicyLuaFFI", "setPoolServerPolicyLuaFFIPerThread":
		if !c.convertCustomPolicy(fn, call) {
			return StatementResult{line, "FuncCall", fn, LevelPartial, fn + "() has dynamic arguments"}
		}
	case "setDynBlocksAction":
		if len(call.Args) < 1 || c.isUnresolvedIdent(call.Args[0]) {
			return StatementResult{line, "FuncCall", fn, LevelPartial, "setDynBlocksAction() has dynamic argument"}
		}
		if v := c.evalArg(call.Args[0]); v != nil {
			ensureMap(c.doc, "dynamic_rules_settings")["default_action"] = fmt.Sprintf("%v", v)
		}
	case "setQueryCountFilter":
		if len(call.Args) < 1 {
			return StatementResult{line, "FuncCall", fn, LevelPartial, "setQueryCountFilter() requires 1 argument"}
		}
		qc := ensureMap(c.doc, "query_count")
		fnName := exprName(call.Args[0])
		if v, ok := evalLiteral(call.Args[0], c.env); ok {
			if s, ok := v.(string); ok {
				fnName = s
			}
		}
		if fnName == "" {
			return StatementResult{line, "FuncCall", fn, LevelPartial, "setQueryCountFilter() has dynamic callback"}
		}
		if code, ok := c.buildFuncCode(fnName); ok {
			qc["filter_function_code"] = code
			c.markFuncUsed(fnName)
		} else {
			qc["filter_function_name"] = fnName
		}
	case "setAPIWritable":
		c.setPosArgs(call.Args, ensureMap(c.doc, "webserver"), "api_read_write", "api_configuration_directory")
	case "setOpenTelemetryInternalTrace":
		if len(call.Args) < 2 {
			return StatementResult{line, "FuncCall", fn, LevelPartial, "setOpenTelemetryInternalTrace() requires 2 arguments"}
		}
		kindVal, ok1 := evalLiteral(call.Args[0], c.env)
		loggersVal, ok2 := evalLiteral(call.Args[1], c.env)
		if !ok1 || !ok2 {
			return StatementResult{line, "FuncCall", fn, LevelPartial, "setOpenTelemetryInternalTrace() has dynamic arguments"}
		}
		entry := map[string]any{"kind": fmt.Sprintf("%v", kindVal), "remote_loggers": toSlice(loggersVal)}
		if len(call.Args) >= 3 {
			if sr, ok := evalLiteral(call.Args[2], c.env); ok {
				entry["sample_rate"] = sr
			}
		}
		ot := ensureMap(ensureMap(c.doc, "logging"), "open_telemetry_tracing")
		ot["enabled"] = true
		appendList(ot, "internal_tracing", entry)
	default:
		if ms, ok := c.schema.SettingsByLua[fn]; ok && len(ms) > 0 {
			if !c.convertSetting(ms, call) {
				return StatementResult{line, "FuncCall", fn, LevelPartial, fn + "() has non-literal argument"}
			}
			return StatementResult{line, "FuncCall", fn, LevelSupported, ""}
		}
		if c.schema.KnownLuaFunctions[fn] {
			return StatementResult{line, "FuncCall", fn, LevelUnsupported, fmt.Sprintf("Unsupported dnsdist Lua function: %s()", fn)}
		}
		return StatementResult{line, "FuncCall", fn, LevelUnsupported, fmt.Sprintf("Unknown Lua function: %s()", fn)}
	}
	return StatementResult{line, "FuncCall", fn, LevelSupported, ""}
}

// convertBind translates setLocal/addLocal/addTLSLocal/addDOQLocal/addDOH*Local into a binds entry.
func (c *converter) convertBind(fn, proto string, hasTLS bool, call *ast.FuncCallExpr) bool {
	if len(call.Args) < 1 {
		return false
	}
	addr, ok := evalLiteral(call.Args[0], c.env)
	if !ok {
		return false
	}
	e := map[string]any{"listen_address": addr, "protocol": proto}
	optsIdx := 1
	if proto == "DNSCrypt" {
		optsIdx = 4
		dc := ensureMap(e, "dnscrypt")
		if len(call.Args) >= 2 {
			if pn, ok := evalLiteral(call.Args[1], c.env); ok {
				dc["provider_name"] = pn
			}
		}
		if len(call.Args) >= 4 {
			if pairs := c.certKeyPairs(call.Args[2], call.Args[3]); len(pairs) > 0 {
				dc["certificates"] = pairs
			}
		}
	} else if hasTLS {
		optsIdx = 3
		if proto == "DoH" {
			if len(call.Args) >= 4 {
				if paths := c.evalSlice(call.Args[3]); len(paths) > 0 {
					ensureMap(e, "doh")["paths"] = paths
				}
			}
			optsIdx = 4
		}
		if len(call.Args) >= 3 {
			if pairs := c.certKeyPairs(call.Args[1], call.Args[2]); len(pairs) > 0 {
				e["tls"] = map[string]any{"certificates": pairs}
			}
		}
	}
	if len(call.Args) > optsIdx {
		c.mergeOpts("bind", call.Args[optsIdx], e)
		c.mergeBindSubOpts(proto, hasTLS, call.Args[optsIdx], e)
	}
	if fn == "setLocal" {
		c.doc["binds"] = []any{e}
	} else {
		appendList(c.doc, "binds", e)
	}
	return true
}

var backendSubAliases = map[string]struct{ section, field string }{
	"healthCheckMode":               {"health_checks", "mode"},
	"checkName":                     {"health_checks", "qname"},
	"checkClass":                    {"health_checks", "qclass"},
	"checkType":                     {"health_checks", "qtype"},
	"checkTimeout":                  {"health_checks", "timeout"},
	"setCD":                         {"health_checks", "set_cd"},
	"maxCheckFailures":              {"health_checks", "max_failures"},
	"checkInterval":                 {"health_checks", "interval"},
	"mustResolve":                   {"health_checks", "must_resolve"},
	"useTCP":                        {"health_checks", "use_tcp"},
	"autoUpgrade":                   {"auto_upgrade", "enabled"},
	"autoUpgradeInterval":           {"auto_upgrade", "interval"},
	"autoUpgradeKeep":               {"auto_upgrade", "keep"},
	"autoUpgradePool":               {"auto_upgrade", "pool"},
	"autoUpgradeDoHKey":             {"auto_upgrade", "doh_key"},
	"autoUpgradeUseLazyHealthCheck": {"auto_upgrade", "use_lazy_health_check"},
	"retries":                       {"tcp", "retries"},
	"tcpConnectTimeout":             {"tcp", "connect_timeout"},
	"tcpSendTimeout":                {"tcp", "send_timeout"},
	"tcpRecvTimeout":                {"tcp", "receive_timeout"},
	"tcpFastOpen":                   {"tcp", "fast_open"},
}

// convertBackend translates newServer() into a backends entry, verifying that address is present.
func (c *converter) convertBackend(call *ast.FuncCallExpr) (Level, string) {
	if len(call.Args) < 1 {
		return LevelUnsupported, "newServer() requires an argument"
	}
	val, ok := evalLiteral(call.Args[0], c.env)
	if !ok {
		return LevelPartial, "newServer() has non-literal argument"
	}
	e := map[string]any{"protocol": "Do53"}
	switch v := val.(type) {
	case string:
		e["address"] = v
	case map[string]any:
		for k, fv := range v {
			switch k {
			case "pool":
				e["pools"] = toSlice(fv)
			case "tls":
				ensureMap(e, "tls")["provider"] = fv
				if e["protocol"] == "Do53" {
					e["protocol"] = "DoT"
				}
			case "dohPath":
				ensureMap(e, "doh")["path"] = fv
				e["protocol"] = "DoH"
			case "validateCertificates":
				ensureMap(e, "tls")["validate_certificate"] = fv
			case "subjectAddr":
				ensureMap(e, "tls")["subject_address"] = fv
			default:
				if spec, ok := backendSubAliases[k]; ok {
					ensureMap(e, spec.section)[spec.field] = fv
				} else if pd, ok := c.schema.MatchStructField("backend", k); ok {
					e[pd.Name] = coerce(pd, fv)
				} else if pd, ok := c.schema.MatchStructField("outgoing_tls", k); ok {
					ensureMap(e, "tls")[pd.Name] = coerce(pd, fv)
				} else if pd, ok := c.schema.MatchStructField("outgoing_doh", k); ok {
					ensureMap(e, "doh")[pd.Name] = coerce(pd, fv)
				} else if pd, ok := c.schema.MatchStructField("outgoing_tcp", k); ok {
					ensureMap(e, "tcp")[pd.Name] = coerce(pd, fv)
				} else if pd, ok := c.schema.MatchStructField("health_check", k); ok {
					ensureMap(e, "health_checks")[pd.Name] = coerce(pd, fv)
				} else if pd, ok := c.schema.MatchStructField("outgoing_auto_upgrade", k); ok {
					ensureMap(e, "auto_upgrade")[pd.Name] = coerce(pd, fv)
				}
			}
		}
	default:
		return LevelUnsupported, "newServer() expects string or table"
	}
	appendList(c.doc, "backends", e)
	if _, hasAddr := e["address"]; !hasAddr {
		return LevelPartial, "newServer() missing required 'address' field"
	}
	return LevelSupported, ""
}

// convertSetting applies schema-driven Lua setter mappings (positional args or options table) to the YAML doc.
func (c *converter) convertSetting(ms []SettingMapping, call *ast.FuncCallExpr) bool {
	if len(call.Args) == 0 {
		return true
	}
	if mp, ok := evalMap(call.Args[0], c.env); ok && len(ms) > 1 {
		for k, v := range mp {
			for _, m := range ms {
				if normKey(m.Field) == normKey(k) {
					ensureMap(c.doc, m.Section)[m.Field] = coerceType(m.Type, v)
				}
			}
		}
		return true
	}
	applied := false
	for i, m := range ms {
		if i < len(call.Args) {
			if v, ok := evalLiteral(call.Args[i], c.env); ok {
				ensureMap(c.doc, m.Section)[m.Field] = coerceType(m.Type, v)
				applied = true
			}
		}
	}
	return applied
}

func (c *converter) setPosArgs(args []ast.Expr, dst map[string]any, fields ...string) {
	for i, f := range fields {
		if i < len(args) {
			if v, ok := evalLiteral(args[i], c.env); ok {
				dst[f] = v
			}
		}
	}
}

func (c *converter) mergeOpts(structName string, expr ast.Expr, dst map[string]any) {
	if m, ok := evalMap(expr, c.env); ok {
		for k, v := range m {
			if pd, ok := c.schema.MatchStructField(structName, k); ok {
				dst[pd.Name] = coerce(pd, v)
			}
		}
	}
}

var bindTCPAliases = map[string]string{
	"maxConcurrentTCPConnections": "max_concurrent_connections",
	"tcpListenQueueSize":          "listen_queue_size",
	"tcpFastOpenSize":             "fast_open_queue_size",
	"maxInFlight":                 "max_in_flight_queries",
}

func (c *converter) mergeSubOpts(structName string, m map[string]any, parent map[string]any, subKey string) {
	sub, _ := parent[subKey].(map[string]any)
	for k, v := range m {
		if pd, ok := c.schema.MatchStructField(structName, k); ok {
			if sub == nil {
				sub = ensureMap(parent, subKey)
			}
			sub[pd.Name] = coerce(pd, v)
		}
	}
}

func (c *converter) mergeBindSubOpts(proto string, hasTLS bool, expr ast.Expr, dst map[string]any) {
	m, ok := evalMap(expr, c.env)
	if !ok {
		return
	}
	c.mergeSubOpts("incoming_tcp", m, dst, "tcp")
	for k, v := range m {
		if field, ok := bindTCPAliases[k]; ok {
			ensureMap(dst, "tcp")[field] = v
		}
	}
	if hasTLS {
		c.mergeSubOpts("incoming_tls", m, dst, "tls")
	}
	if proto == "DoH" {
		c.mergeSubOpts("incoming_doh", m, dst, "doh")
	}
	if proto == "DoQ" || proto == "DoH3" {
		c.mergeSubOpts("incoming_doq", m, dst, "doq")
		c.mergeSubOpts("incoming_quic", m, dst, "quic")
	}
}

func (c *converter) evalArg(expr ast.Expr) any {
	if v, ok := evalLiteral(expr, c.env); ok {
		return v
	}
	if attr, ok := expr.(*ast.AttrGetExpr); ok {
		if s, ok := attr.Key.(*ast.StringExpr); ok {
			return s.Value
		}
	}
	if n := exprName(expr); n != "" {
		return n
	}
	return nil
}

func (c *converter) evalSlice(expr ast.Expr) []any {
	v, _ := evalLiteral(expr, c.env)
	return toSlice(v)
}

func (c *converter) ensurePool(name string) map[string]any {
	if p, ok := c.pools[name]; ok {
		return p
	}
	p := map[string]any{"name": name}
	c.pools[name] = p
	appendList(c.doc, "pools", p)
	return p
}

func ensureMap(parent map[string]any, key string) map[string]any {
	if m, ok := parent[key].(map[string]any); ok {
		return m
	}
	m := map[string]any{}
	parent[key] = m
	return m
}

func appendList(parent map[string]any, key string, item any) {
	list, _ := parent[key].([]any)
	parent[key] = append(list, item)
}

func toSlice(v any) []any {
	switch x := v.(type) {
	case string:
		return []any{x}
	case []any:
		return x
	}
	return nil
}

// coerce normalizes a Lua value to match the expected YAML/Rust schema type (e.g. wrapping scalars in Vec<>).
func coerce(p ParamDef, v any) any {
	if p.RustType != "" {
		return coerceType(p.RustType, v)
	}
	return coerceType(p.Type, v)
}

func coerceType(t string, v any) any {
	if strings.HasPrefix(t, "Vec<") {
		if _, ok := v.([]any); !ok {
			return []any{v}
		}
	}
	if t == "String" {
		if _, ok := v.(string); !ok {
			return fmt.Sprintf("%v", v)
		}
	}
	return v
}

type dbrRuleSpec struct {
	yamlType string
	fields   []string
	optStart int
	warnKey  string
}

var dbrRuleSpecs = map[string]dbrRuleSpec{
	"setQueryRate":          {"query-rate", []string{"rate", "seconds", "comment", "action_duration"}, 4, "warning_rate"},
	"setResponseByteRate":   {"response-byte-rate", []string{"rate", "seconds", "comment", "action_duration"}, 4, "warning_rate"},
	"setRCodeRate":          {"rcode-rate", []string{"rcode", "rate", "seconds", "comment", "action_duration"}, 5, "warning_rate"},
	"setQTypeRate":          {"qtype-rate", []string{"qtype", "rate", "seconds", "comment", "action_duration"}, 5, "warning_rate"},
	"setQTypeRatio":         {"qtype-ratio", []string{"qtype", "ratio", "seconds", "comment", "action_duration", "minimum_number_of_responses"}, 6, "warning_ratio"},
	"setRCodeRatio":         {"rcode-ratio", []string{"rcode", "ratio", "seconds", "comment", "action_duration", "minimum_number_of_responses"}, 6, "warning_ratio"},
	"setAllowedRCodesRatio": {"allowed-rcodes-ratio", []string{"allowed_rcodes", "ratio", "seconds", "comment", "action_duration", "minimum_number_of_responses"}, 6, "warning_ratio"},
	"setCacheMissRatio":     {"cache-miss-ratio", []string{"ratio", "seconds", "comment", "action_duration", "minimum_number_of_responses"}, 5, "warning_ratio"},
}

func (c *converter) isUnresolvedIdent(expr ast.Expr) bool {
	ident, ok := expr.(*ast.IdentExpr)
	if !ok {
		return false
	}
	_, inEnv := c.env[ident.Value]
	return !inEnv
}

func (c *converter) evalArgSlice(expr ast.Expr) ([]any, bool) {
	if tbl, ok := expr.(*ast.TableExpr); ok {
		out := make([]any, 0, len(tbl.Fields))
		for _, f := range tbl.Fields {
			if f.Key != nil || c.isUnresolvedIdent(f.Value) {
				return nil, false
			}
			v := c.evalArg(f.Value)
			if v == nil {
				return nil, false
			}
			out = append(out, v)
		}
		return out, true
	}
	if c.isUnresolvedIdent(expr) {
		return nil, false
	}
	v := c.evalArg(expr)
	if v == nil {
		return nil, false
	}
	return toSlice(v), true
}

func (c *converter) convertDBRGMethod(recv, fn string, call *ast.FuncCallExpr) (Level, string) {
	group := c.dbrgs[recv]
	switch fn {
	case "setMasks":
		c.setPosArgs(call.Args, group, "mask_ipv4", "mask_ipv6", "mask_port")
		return LevelSupported, ""
	case "excludeRange", "includeRange", "excludeDomain":
		if len(call.Args) < 1 {
			return LevelPartial, recv + ":" + fn + "() missing argument"
		}
		vals, ok := c.evalArgSlice(call.Args[0])
		if !ok {
			return LevelPartial, recv + ":" + fn + "() has dynamic argument"
		}
		field := map[string]string{
			"excludeRange":  "exclude_ranges",
			"includeRange":  "include_ranges",
			"excludeDomain": "exclude_domains",
		}[fn]
		for _, v := range vals {
			appendList(group, field, v)
		}
		return LevelSupported, ""
	}

	spec, ok := dbrRuleSpecs[fn]
	if !ok {
		return LevelUnsupported, ""
	}
	if len(call.Args) < len(spec.fields) {
		return LevelPartial, recv + ":" + fn + "() missing required arguments"
	}
	rule := map[string]any{"type": spec.yamlType}
	for i, field := range spec.fields {
		arg := call.Args[i]
		if field == "allowed_rcodes" {
			vals, ok := c.evalArgSlice(arg)
			if !ok {
				return LevelPartial, recv + ":" + fn + "() has dynamic argument"
			}
			rule[field] = vals
			continue
		}
		if c.isUnresolvedIdent(arg) {
			return LevelPartial, recv + ":" + fn + "() has dynamic argument"
		}
		v := c.evalArg(arg)
		if v == nil {
			return LevelPartial, recv + ":" + fn + "() has dynamic argument"
		}
		if field == "rcode" || field == "qtype" {
			v = fmt.Sprintf("%v", v)
		}
		rule[field] = v
	}

	optIdx := 0
	for _, arg := range call.Args[spec.optStart:] {
		if _, isTbl := arg.(*ast.TableExpr); isTbl {
			c.mergeOpts("dynamic_rule", arg, rule)
			continue
		}
		if isNilExpr(arg) {
			optIdx++
			continue
		}
		if c.isUnresolvedIdent(arg) {
			return LevelPartial, recv + ":" + fn + "() has dynamic argument"
		}
		v := c.evalArg(arg)
		if v == nil {
			return LevelPartial, recv + ":" + fn + "() has dynamic argument"
		}
		switch optIdx {
		case 0:
			rule["action"] = fmt.Sprintf("%v", v)
		case 1:
			rule[spec.warnKey] = v
		case 2:
			if spec.yamlType == "cache-miss-ratio" {
				rule["minimum_global_cache_hit_ratio"] = v
			}
		}
		optIdx++
	}
	appendList(group, "rules", rule)
	return LevelSupported, ""
}

func (c *converter) evalSuffixArg(expr ast.Expr) ([]any, bool) {
	if v, ok := evalLiteral(expr, c.env); ok {
		if s := toSlice(v); len(s) > 0 {
			return s, true
		}
	}
	if fc, ok := expr.(*ast.FuncCallExpr); ok {
		if fn, _, _ := callInfo(fc); fn == "newDNSName" && len(fc.Args) == 1 {
			if v, ok := evalLiteral(fc.Args[0], c.env); ok {
				if s, ok := v.(string); ok {
					return []any{s}, true
				}
			}
		}
	}
	if tbl, ok := expr.(*ast.TableExpr); ok {
		var out []any
		for _, f := range tbl.Fields {
			if f.Key != nil {
				return nil, false
			}
			vals, ok := c.evalSuffixArg(f.Value)
			if !ok {
				return nil, false
			}
			out = append(out, vals...)
		}
		return out, true
	}
	return nil, false
}

func (c *converter) addNameSet(set *smnState, arg ast.Expr) bool {
	vals, ok := c.evalSuffixArg(arg)
	if !ok {
		set.static = false
		return false
	}
	set.suffixes = append(set.suffixes, vals...)
	return true
}

func (c *converter) certKeyPairs(certExpr, keyExpr ast.Expr) []any {
	certs, keys := c.evalSlice(certExpr), c.evalSlice(keyExpr)
	var pairs []any
	for i := 0; i < len(certs) && i < len(keys); i++ {
		pairs = append(pairs, map[string]any{"certificate": certs[i], "key": keys[i]})
	}
	return pairs
}

func (c *converter) convertCustomPolicy(fn string, call *ast.FuncCallExpr) bool {
	if len(call.Args) < 2 {
		return false
	}
	polName, ok := evalLiteral(call.Args[0], c.env)
	if !ok {
		return false
	}
	polStr, ok := polName.(string)
	if !ok || polStr == "" {
		return false
	}
	fnName := exprName(call.Args[1])
	if v, ok := evalLiteral(call.Args[1], c.env); ok {
		if s, ok := v.(string); ok {
			fnName = s
		}
	}
	if fnName == "" {
		return false
	}
	entry := map[string]any{"name": polStr}
	if code, exists := c.buildFuncCode(fnName); exists {
		entry["function_code"] = code
		c.markFuncUsed(fnName)
	} else {
		entry["function_name"] = fnName
	}
	if strings.Contains(fn, "FFI") {
		entry["ffi"] = true
	}
	if strings.Contains(fn, "PerThread") {
		entry["per_thread"] = true
	}
	lbp := ensureMap(c.doc, "load_balancing_policies")
	appendList(lbp, "custom_policies", entry)
	if strings.HasPrefix(fn, "setServerPolicyLua") {
		lbp["default_policy"] = polStr
	} else if strings.HasPrefix(fn, "setPoolServerPolicyLua") {
		if len(call.Args) < 3 {
			return false
		}
		pv, ok := evalLiteral(call.Args[2], c.env)
		if !ok {
			return false
		}
		if ps, ok := pv.(string); ok && ps != "" {
			c.ensurePool(ps)["policy"] = polStr
		}
	}
	return true
}

var bpfMapFields = map[string]struct{ section, field string }{
	"ipv4MaxItems":     {"ipv4", "max_entries"},
	"ipv4PinnedPath":   {"ipv4", "pinned_path"},
	"ipv6MaxItems":     {"ipv6", "max_entries"},
	"ipv6PinnedPath":   {"ipv6", "pinned_path"},
	"cidr4MaxItems":    {"cidr_ipv4", "max_entries"},
	"cidr4PinnedPath":  {"cidr_ipv4", "pinned_path"},
	"cidr6MaxItems":    {"cidr_ipv6", "max_entries"},
	"cidr6PinnedPath":  {"cidr_ipv6", "pinned_path"},
	"qnamesMaxItems":   {"qnames", "max_entries"},
	"qnamesPinnedPath": {"qnames", "pinned_path"},
}

func (c *converter) convertBPFFilter(call *ast.FuncCallExpr) (map[string]any, bool) {
	out := map[string]any{}
	if len(call.Args) == 0 {
		return out, true
	}
	if len(call.Args) == 1 {
		if _, isTbl := call.Args[0].(*ast.TableExpr); isTbl {
			m, ok := evalMap(call.Args[0], c.env)
			if !ok {
				return nil, false
			}
			for k, v := range m {
				if k == "external" {
					out["external"] = v
					continue
				}
				if spec, ok := bpfMapFields[k]; ok {
					ensureMap(out, spec.section)[spec.field] = v
				}
			}
			return out, true
		}
	}
	posSecs := []string{"ipv4", "ipv6", "qnames"}
	for i, sec := range posSecs {
		if i >= len(call.Args) {
			break
		}
		v, ok := evalLiteral(call.Args[i], c.env)
		if !ok {
			return nil, false
		}
		ensureMap(out, sec)["max_entries"] = v
	}
	return out, true
}

var svcOptFields = map[string]struct {
	field string
	slice bool
}{
	"mandatory":     {"mandatory_params", true},
	"alpn":          {"alpns", true},
	"noDefaultAlpn": {"no_default_alpn", false},
	"port":          {"port", false},
	"ipv4hint":      {"ipv4_hints", true},
	"ipv6hint":      {"ipv6_hints", true},
	"ech":           {"ech", false},
}

func (c *converter) evalSVCRecordParameters(call *ast.FuncCallExpr) (map[string]any, bool) {
	if len(call.Args) < 2 {
		return nil, false
	}
	prio, ok1 := evalLiteral(call.Args[0], c.env)
	target, ok2 := evalLiteral(call.Args[1], c.env)
	if !ok1 || !ok2 {
		return nil, false
	}
	out := map[string]any{"priority": prio, "target": target}
	if len(call.Args) >= 3 {
		opts, ok := evalMap(call.Args[2], c.env)
		if !ok {
			return nil, false
		}
		for k, v := range opts {
			if spec, ok := svcOptFields[k]; ok {
				if spec.slice {
					out[spec.field] = toSlice(v)
				} else {
					out[spec.field] = v
				}
				continue
			}
			appendList(out, "additional_params", map[string]any{"key": k, "value": fmt.Sprintf("%v", v)})
		}
	}
	return out, true
}

func (c *converter) evalSVCList(expr ast.Expr) ([]any, bool) {
	if fc, ok := expr.(*ast.FuncCallExpr); ok {
		if fn, _, _ := callInfo(fc); fn == "newSVCRecordParameters" {
			e, ok := c.evalSVCRecordParameters(fc)
			if !ok {
				return nil, false
			}
			return []any{e}, true
		}
	}
	tbl, ok := expr.(*ast.TableExpr)
	if !ok || len(tbl.Fields) == 0 {
		return nil, false
	}
	var out []any
	for _, f := range tbl.Fields {
		if f.Key != nil {
			return nil, false
		}
		if fc, ok := f.Value.(*ast.FuncCallExpr); ok {
			if fn, _, _ := callInfo(fc); fn == "newSVCRecordParameters" {
				e, ok := c.evalSVCRecordParameters(fc)
				if !ok {
					return nil, false
				}
				out = append(out, e)
				continue
			}
		}
		if ident, ok := f.Value.(*ast.IdentExpr); ok {
			if m, ok := c.env[ident.Value].(map[string]any); ok {
				out = append(out, m)
				continue
			}
		}
		return nil, false
	}
	return out, true
}
