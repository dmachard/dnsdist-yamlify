package yamlify

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yuin/gopher-lua/ast"
	"github.com/yuin/gopher-lua/parse"
)

func parseFirstStmt(t *testing.T, src string) ast.Stmt {
	t.Helper()
	stmts, err := parse.Parse(strings.NewReader(src), "test.lua")
	if err != nil || len(stmts) == 0 {
		t.Fatalf("parse %q: err=%v len=%d", src, err, len(stmts))
	}
	return stmts[0]
}

func TestLuaCallInfo(t *testing.T) {
	cases := []struct {
		src      string
		wantName string
		wantRecv string
		wantMeth bool
	}{
		{`setLocal("0.0.0.0:53")`, "setLocal", "", false},
		{`nmg:addMask("10.0.0.0/8")`, "addMask", "nmg", true},
		{`io.popen("id")`, "io.popen", "io", false},
	}
	for _, tc := range cases {
		stmt := parseFirstStmt(t, tc.src).(*ast.FuncCallStmt)
		name, recv, isMeth := callInfo(stmt.Expr.(*ast.FuncCallExpr))
		if name != tc.wantName || recv != tc.wantRecv || isMeth != tc.wantMeth {
			t.Errorf("%s: got (%q,%q,%v), want (%q,%q,%v)", tc.src, name, recv, isMeth, tc.wantName, tc.wantRecv, tc.wantMeth)
		}
	}
}

func TestLuaEvalLiteralAndMap(t *testing.T) {
	env := map[string]any{"host": "127.0.0.1"}

	assign := parseFirstStmt(t, `x = host .. ":53"`).(*ast.AssignStmt)
	v, ok := evalLiteral(assign.Rhs[0], env)
	if !ok || v != "127.0.0.1:53" {
		t.Fatalf("concat: got (%v,%v), want (127.0.0.1:53,true)", v, ok)
	}

	assignArr := parseFirstStmt(t, `x = { "a", "b", -3, true }`).(*ast.AssignStmt)
	v, ok = evalLiteral(assignArr.Rhs[0], env)
	if !ok || !reflect.DeepEqual(v, []any{"a", "b", -3, true}) {
		t.Fatalf("array: got (%#v,%v)", v, ok)
	}

	for _, tc := range []struct {
		src  string
		want int
	}{
		{`x = 075`, 75},
		{`x = 0x2A`, 42},
	} {
		assignNumber := parseFirstStmt(t, tc.src).(*ast.AssignStmt)
		v, ok = evalLiteral(assignNumber.Rhs[0], env)
		if !ok || v != tc.want {
			t.Errorf("number %q: got (%v,%v), want (%d,true)", tc.src, v, ok, tc.want)
		}
	}

	assignMap := parseFirstStmt(t, `x = { address = host, port = 53 }`).(*ast.AssignStmt)
	m, ok := evalMap(assignMap.Rhs[0], env)
	if !ok || m["address"] != "127.0.0.1" || m["port"] != 53 {
		t.Fatalf("map: got (%#v,%v)", m, ok)
	}

	// Leading-zero decimals must not be parsed as octal; 0x remains hexadecimal.
	for _, tc := range []struct {
		src  string
		want any
	}{
		{"x = 075", 75},
		{"x = -075", -75},
		{"x = 0x10", 16},
		{"x = -0X10", -16},
		{"x = 1.5", 1.5},
	} {
		a := parseFirstStmt(t, tc.src).(*ast.AssignStmt)
		got, ok := evalLiteral(a.Rhs[0], env)
		if !ok || got != tc.want {
			t.Errorf("%s: got (%#v,%v), want (%#v,true)", tc.src, got, ok, tc.want)
		}
	}
}

func TestLuaIsDynamic(t *testing.T) {
	for _, fn := range []string{"io.popen", "os.getenv", "require", "dofile"} {
		if !isDynamic(fn) {
			t.Errorf("expected %q to be dynamic", fn)
		}
	}
	for _, fn := range []string{"setLocal", "newServer", "addAction"} {
		if isDynamic(fn) {
			t.Errorf("expected %q not to be dynamic", fn)
		}
	}
}
