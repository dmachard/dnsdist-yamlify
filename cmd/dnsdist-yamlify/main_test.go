package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLICheckAnalyzeConvert(t *testing.T) {
	dir := t.TempDir()
	luaPath := filepath.Join(dir, "config.lua")
	ymlPath := filepath.Join(dir, "config.yml")

	src := `
setLocal("0.0.0.0:53", { reusePort = true })
setACL("0.0.0.0/0")
newServer({ address = "1.1.1.1:53", pool = "default" })
addAction(AllRule(), PoolAction("default"))
`
	if err := os.WriteFile(luaPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// check
	var out, errBuf bytes.Buffer
	if code := run([]string{"check", luaPath}, &out, &errBuf); code != 0 {
		t.Fatalf("check failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Status: PASS") || !strings.Contains(out.String(), "100%") {
		t.Fatalf("unexpected check output:\n%s", out.String())
	}

	// check -v (detailed statement breakdown)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "-v", luaPath}, &out, &errBuf); code != 0 {
		t.Fatalf("check -v failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Statement breakdown:") || !strings.Contains(out.String(), "setLocal") {
		t.Fatalf("unexpected check -v output:\n%s", out.String())
	}

	// convert -o
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"convert", luaPath, "-o", ymlPath}, &out, &errBuf); code != 0 {
		t.Fatalf("convert failed: code=%d stderr=%s", code, errBuf.String())
	}
	data, err := os.ReadFile(ymlPath)
	if err != nil {
		t.Fatalf("expected output YAML at %s: %v", ymlPath, err)
	}
	if !strings.Contains(string(data), "listen_address: 0.0.0.0:53") {
		t.Fatalf("unexpected YAML content:\n%s", string(data))
	}
}
