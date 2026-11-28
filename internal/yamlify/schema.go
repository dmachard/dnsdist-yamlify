package yamlify

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed data/schema.json
var embeddedSchemaJSON []byte

// ParamDef describes a single YAML field extracted from PowerDNS definitions.
type ParamDef struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	RustType string `json:"rust_type,omitempty"`
}

// RuleDef maps a Lua selector or action constructor to its YAML type and parameters.
type RuleDef struct {
	YAMLType   string     `json:"yaml_type"`
	Parameters []ParamDef `json:"parameters,omitempty"`
}

// SettingMapping maps a Lua setter function (e.g. setSecurityPollSuffix) to a YAML section/field.
type SettingMapping struct {
	Section string `json:"section"`
	Field   string `json:"field"`
	Type    string `json:"type"`
}

// Schema holds dnsdist metadata extracted automatically from PowerDNS official sources.
type Schema struct {
	Version              string                      `json:"version"`
	SelectorsByLua       map[string]RuleDef          `json:"selectors_by_lua"`
	ActionsByLua         map[string]RuleDef          `json:"actions_by_lua"`
	ResponseActionsByLua map[string]RuleDef          `json:"response_actions_by_lua"`
	SettingsByLua        map[string][]SettingMapping `json:"settings_by_lua"`
	Structs              map[string][]ParamDef       `json:"structs"`
	KnownLuaFunctions    map[string]bool             `json:"known_lua_functions"`
}

var writeFuncRe = regexp.MustCompile(`writeFunction\(\s*"([A-Za-z_][A-Za-z0-9_]*)"`)

// LoadSchema decodes the embedded PowerDNS schema JSON.
func LoadSchema() (*Schema, error) {
	var s Schema
	return &s, json.Unmarshal(embeddedSchemaJSON, &s)
}

// SaveJSON writes the schema to disk as indented JSON.
func (s *Schema) SaveJSON(path string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// MatchStructField matches a Lua table option key (camelCase or snake_case)
// against the known YAML fields of a dnsdist struct.
func (s *Schema) MatchStructField(structName, luaKey string) (ParamDef, bool) {
	norm := normKey(luaKey)
	for _, p := range s.Structs[structName] {
		if normKey(p.Name) == norm {
			return p, true
		}
	}
	return ParamDef{}, false
}

// ExtractSchemaFromSource accepts either a local pdns/dnsdistdist directory or a Git repository URL.
func ExtractSchemaFromSource(source, ref string) (*Schema, error) {
	if !isGitURL(source) {
		return ExtractSchema(source)
	}
	tmp, err := os.MkdirTemp("", "pdns-extract-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	args := []string{"clone", "--depth", "1", "--filter=blob:none", "--sparse"}
	if ref != "" {
		args = append(args, "--branch", ref)
	}
	args = append(args, source, tmp)
	if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("git clone %s: %w (%s)", source, err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("git", "-C", tmp, "sparse-checkout", "set", "pdns/dnsdistdist").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("git sparse-checkout: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return ExtractSchema(filepath.Join(tmp, "pdns", "dnsdistdist"))
}

func isGitURL(s string) bool {
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") ||
		strings.HasPrefix(s, "git@") || strings.HasPrefix(s, "file://")
}

// ExtractSchema reads PowerDNS YAML definitions and C++ writeFunction bindings.
func ExtractSchema(pdnsDir string) (*Schema, error) {
	s := &Schema{
		Version:              "2.x",
		SelectorsByLua:       map[string]RuleDef{},
		ActionsByLua:         map[string]RuleDef{},
		ResponseActionsByLua: map[string]RuleDef{},
		SettingsByLua:        map[string][]SettingMapping{},
		Structs:              map[string][]ParamDef{},
		KnownLuaFunctions:    map[string]bool{},
	}

	if err := extractSettings(filepath.Join(pdnsDir, "dnsdist-settings-definitions.yml"), s); err != nil {
		return nil, err
	}
	for _, spec := range []struct {
		file, suffix string
		dst          map[string]RuleDef
	}{
		{"dnsdist-selectors-definitions.yml", "Rule", s.SelectorsByLua},
		{"dnsdist-actions-definitions.yml", "Action", s.ActionsByLua},
		{"dnsdist-response-actions-definitions.yml", "ResponseAction", s.ResponseActionsByLua},
	} {
		if err := extractRules(filepath.Join(pdnsDir, spec.file), spec.suffix, spec.dst, s.KnownLuaFunctions); err != nil {
			return nil, err
		}
	}

	entries, err := os.ReadDir(pdnsDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "dnsdist-") || !strings.HasSuffix(e.Name(), ".cc") {
			continue
		}
		if data, err := os.ReadFile(filepath.Join(pdnsDir, e.Name())); err == nil {
			for _, m := range writeFuncRe.FindAllSubmatch(data, -1) {
				s.KnownLuaFunctions[string(m[1])] = true
			}
		}
	}
	return s, nil
}

type rawParam struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	RustType string `yaml:"rust-type"`
	LuaName  string `yaml:"lua-name"`
}

func extractSettings(path string, s *Schema) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read settings: %w", err)
	}
	var raw map[string]struct {
		Parameters []rawParam `yaml:"parameters"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return err
	}
	for section, sec := range raw {
		for _, p := range sec.Parameters {
			s.Structs[section] = append(s.Structs[section], ParamDef{Name: p.Name, Type: p.Type, RustType: p.RustType})
			if p.LuaName != "" {
				s.SettingsByLua[p.LuaName] = append(s.SettingsByLua[p.LuaName], SettingMapping{Section: section, Field: p.Name, Type: p.Type})
				s.KnownLuaFunctions[p.LuaName] = true
			}
		}
	}
	return nil
}

func extractRules(path, suffix string, dst map[string]RuleDef, known map[string]bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	var items []struct {
		Name            string     `yaml:"name"`
		NoLuaEquivalent bool       `yaml:"no-lua-equivalent"`
		Parameters      []rawParam `yaml:"parameters"`
	}
	if err := yaml.Unmarshal(data, &items); err != nil {
		return err
	}
	for _, it := range items {
		if it.NoLuaEquivalent {
			continue
		}
		yt := toObjectName(it.Name)
		luaName := yt + suffix
		var params []ParamDef
		for _, p := range it.Parameters {
			params = append(params, ParamDef{Name: p.Name, Type: p.Type, RustType: p.RustType})
		}
		dst[luaName] = RuleDef{YAMLType: yt, Parameters: params}
		known[luaName] = true
	}
	return nil
}

// toObjectName converts kebab-case/snake_case PowerDNS names to PascalCase YAML types.
func toObjectName(name string) string {
	var b strings.Builder
	up := true
	for _, r := range name {
		if r == '-' || r == '_' {
			up = true
			continue
		}
		if up {
			b.WriteString(strings.ToUpper(string(r)))
			up = false
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// normKey normalizes identifiers for case- and separator-insensitive matching.
func normKey(k string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(k), "_", ""), "-", "")
}
