package yamlify

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestExtractAndLoadSchema(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "dnsdist-settings-definitions.yml"), `
security_polling:
  parameters:
    - name: "suffix"
      type: "String"
      lua-name: "setSecurityPollSuffix"
bind:
  parameters:
    - name: "reuseport"
      type: "bool"
`)
	mustWrite(t, filepath.Join(dir, "dnsdist-selectors-definitions.yml"), "- name: \"all\"\n")
	mustWrite(t, filepath.Join(dir, "dnsdist-actions-definitions.yml"), "- name: \"Pool\"\n  parameters:\n    - name: \"pool_name\"\n      type: \"String\"\n")
	mustWrite(t, filepath.Join(dir, "dnsdist-response-actions-definitions.yml"), "- name: \"drop\"\n")
	mustWrite(t, filepath.Join(dir, "dnsdist-lua.cc"), `luaCtx.writeFunction("showServers", [](){});`)

	s, err := ExtractSchema(dir)
	if err != nil {
		t.Fatalf("ExtractSchema: %v", err)
	}
	if s.SelectorsByLua["AllRule"].YAMLType != "All" || s.ActionsByLua["PoolAction"].YAMLType != "Pool" {
		t.Fatalf("unexpected extracted rules: %+v %+v", s.SelectorsByLua, s.ActionsByLua)
	}
	if p, ok := s.MatchStructField("bind", "reusePort"); !ok || p.Name != "reuseport" {
		t.Fatalf("expected reusePort -> reuseport, got %+v", p)
	}
	if !s.KnownLuaFunctions["showServers"] {
		t.Fatalf("expected showServers in KnownLuaFunctions")
	}

	emb, err := LoadSchema()
	if err != nil {
		t.Fatalf("LoadSchema: %v", err)
	}
	if len(emb.SelectorsByLua) < 40 || len(emb.ActionsByLua) < 40 || len(emb.SettingsByLua) < 60 {
		t.Fatalf("embedded schema looks incomplete: sel=%d act=%d set=%d",
			len(emb.SelectorsByLua), len(emb.ActionsByLua), len(emb.SettingsByLua))
	}
}

func TestExtractSchemaFromGitURL(t *testing.T) {
	repo := t.TempDir()
	pdnsDir := filepath.Join(repo, "pdns", "dnsdistdist")
	if err := os.MkdirAll(pdnsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(pdnsDir, "dnsdist-settings-definitions.yml"), "security_polling:\n  parameters:\n    - name: suffix\n      type: String\n      lua-name: setSecurityPollSuffix\n")
	mustWrite(t, filepath.Join(pdnsDir, "dnsdist-selectors-definitions.yml"), "- name: all\n")
	mustWrite(t, filepath.Join(pdnsDir, "dnsdist-actions-definitions.yml"), "- name: drop\n")
	mustWrite(t, filepath.Join(pdnsDir, "dnsdist-response-actions-definitions.yml"), "- name: allow\n")
	mustWrite(t, filepath.Join(pdnsDir, "dnsdist-lua.cc"), `luaCtx.writeFunction("setLocal", [](){});`)

	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.email", "test@local"},
		{"config", "user.name", "test"},
		{"add", "."},
		{"commit", "-q", "-m", "init"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}

	s, err := ExtractSchemaFromSource("file://"+repo, "")
	if err != nil {
		t.Fatalf("ExtractSchemaFromSource: %v", err)
	}
	if s.SelectorsByLua["AllRule"].YAMLType != "All" || !s.KnownLuaFunctions["setLocal"] {
		t.Fatalf("unexpected schema from git URL: %+v", s)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
