package yamlify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ServerSnapshot holds comparable static fields for a dnsdist backend server.
type ServerSnapshot struct {
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Weight  int      `json:"weight"`
	Order   int      `json:"order"`
	Pools   []string `json:"pools"`
}

// RuleSnapshot holds comparable static fields for a dnsdist query or response rule.
type RuleSnapshot struct {
	Name   string `json:"name"`
	Rule   string `json:"rule"`
	Action string `json:"action"`
}

// RuntimeSnapshot captures comparable runtime state from GET /api/v1/servers/localhost.
type RuntimeSnapshot struct {
	Servers                    []ServerSnapshot `json:"servers"`
	Rules                      []RuleSnapshot   `json:"rules"`
	ResponseRules              []RuleSnapshot   `json:"response-rules"`
	CacheHitResponseRules      []RuleSnapshot   `json:"cache-hit-response-rules"`
	CacheInsertedResponseRules []RuleSnapshot   `json:"cache-inserted-response-rules"`
	SelfAnsweredResponseRules  []RuleSnapshot   `json:"self-answered-response-rules"`
	ACL                        []string         `json:"-"`
}

// VerifyResult summarizes the runtime equivalence comparison between Lua and YAML configs.
type VerifyResult struct {
	Match    bool
	Diffs    []string
	Report   *Report
	Snapshot *RuntimeSnapshot
}

// FormatText renders the verification result for CLI output.
func (v *VerifyResult) FormatText() string {
	var b strings.Builder
	if v.Match {
		fmt.Fprintf(&b, "PASS: converted YAML matches original Lua runtime state (compatibility: %d%%)\n", v.Report.CompatibilityPct)
	} else {
		fmt.Fprintf(&b, "DIFF: %d mismatch(es) between original Lua and converted YAML (compatibility: %d%%)\n", len(v.Diffs), v.Report.CompatibilityPct)
	}
	if s := v.Snapshot; s != nil {
		fmt.Fprintf(&b, "  - acl:            %d checked\n", len(s.ACL))
		for i, a := range s.ACL {
			fmt.Fprintf(&b, "      [%d] %s\n", i, a)
		}
		fmt.Fprintf(&b, "  - servers:        %d checked\n", len(s.Servers))
		for i, srv := range s.Servers {
			pools := strings.Join(srv.Pools, ",")
			if pools == "" {
				pools = "-"
			}
			fmt.Fprintf(&b, "      [%d] %s (pools: %s, weight: %d, order: %d)\n", i, srv.Address, pools, srv.Weight, srv.Order)
		}
		writeRules := func(label string, rules []RuleSnapshot, always bool) {
			if !always && len(rules) == 0 {
				return
			}
			fmt.Fprintf(&b, "  - %-15s %d checked\n", label+":", len(rules))
			for i, r := range rules {
				name := ""
				if r.Name != "" {
					name = fmt.Sprintf("%q ", r.Name)
				}
				fmt.Fprintf(&b, "      [%d] %s%s -> %s\n", i, name, r.Rule, r.Action)
			}
		}
		writeRules("rules", s.Rules, true)
		writeRules("response-rules", s.ResponseRules, true)
		writeRules("cache-hit", s.CacheHitResponseRules, false)
		writeRules("cache-inserted", s.CacheInsertedResponseRules, false)
		writeRules("self-answered", s.SelfAnsweredResponseRules, false)
	}
	if len(v.Diffs) > 0 {
		fmt.Fprintln(&b, "\nMismatches:")
		for _, d := range v.Diffs {
			fmt.Fprintf(&b, "  - %s\n", d)
		}
	}
	return b.String()
}

var volatileLogCountersRe = regexp.MustCompile(`\(\d+ frames sent, \d+ dropped, \d+ permanent failures\)`)

func normalizeActionText(s string) string {
	return strings.TrimSpace(volatileLogCountersRe.ReplaceAllString(s, "(counters)"))
}

func parseSnapshot(data []byte) (*RuntimeSnapshot, error) {
	var raw struct {
		RuntimeSnapshot
		ACL json.RawMessage `json:"acl"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode dnsdist API response: %w", err)
	}
	out := raw.RuntimeSnapshot
	if len(raw.ACL) > 0 && string(raw.ACL) != "null" {
		var aclStr string
		if err := json.Unmarshal(raw.ACL, &aclStr); err == nil {
			for _, part := range strings.Split(aclStr, ",") {
				if p := strings.TrimSpace(part); p != "" {
					out.ACL = append(out.ACL, p)
				}
			}
		} else {
			if err := json.Unmarshal(raw.ACL, &out.ACL); err != nil {
				return nil, fmt.Errorf("decode dnsdist API acl: %w", err)
			}
		}
	}
	for i := range out.Servers {
		sort.Strings(out.Servers[i].Pools)
	}
	normRules := func(rules []RuleSnapshot) {
		for i := range rules {
			rules[i].Action = normalizeActionText(rules[i].Action)
		}
	}
	normRules(out.Rules)
	normRules(out.ResponseRules)
	normRules(out.CacheHitResponseRules)
	normRules(out.CacheInsertedResponseRules)
	normRules(out.SelfAnsweredResponseRules)
	sort.Strings(out.ACL)
	return &out, nil
}

// CompareSnapshots diffs two normalized dnsdist runtime snapshots and returns human-readable mismatches.
func CompareSnapshots(want, got *RuntimeSnapshot) []string {
	var diffs []string
	if !reflect.DeepEqual(want.ACL, got.ACL) {
		diffs = append(diffs, fmt.Sprintf("acl: lua=%v yaml=%v", want.ACL, got.ACL))
	}
	compareServers := func(a, b []ServerSnapshot) {
		if len(a) != len(b) {
			diffs = append(diffs, fmt.Sprintf("servers count: lua=%d yaml=%d", len(a), len(b)))
		}
		n := len(a)
		if len(b) < n {
			n = len(b)
		}
		for i := 0; i < n; i++ {
			if !reflect.DeepEqual(a[i], b[i]) {
				diffs = append(diffs, fmt.Sprintf("server[%d]: lua=%+v yaml=%+v", i, a[i], b[i]))
			}
		}
	}
	compareRuleList := func(label string, a, b []RuleSnapshot) {
		if len(a) != len(b) {
			diffs = append(diffs, fmt.Sprintf("%s count: lua=%d yaml=%d", label, len(a), len(b)))
		}
		n := len(a)
		if len(b) < n {
			n = len(b)
		}
		for i := 0; i < n; i++ {
			if a[i] != b[i] {
				diffs = append(diffs, fmt.Sprintf("%s[%d]: lua={name:%q rule:%q action:%q} yaml={name:%q rule:%q action:%q}",
					label, i, a[i].Name, a[i].Rule, a[i].Action, b[i].Name, b[i].Rule, b[i].Action))
			}
		}
	}
	compareServers(want.Servers, got.Servers)
	compareRuleList("rules", want.Rules, got.Rules)
	compareRuleList("response-rules", want.ResponseRules, got.ResponseRules)
	compareRuleList("cache-hit-response-rules", want.CacheHitResponseRules, got.CacheHitResponseRules)
	compareRuleList("cache-inserted-response-rules", want.CacheInsertedResponseRules, got.CacheInsertedResponseRules)
	compareRuleList("self-answered-response-rules", want.SelfAnsweredResponseRules, got.SelfAnsweredResponseRules)
	return diffs
}

// VerifyFile converts a Lua config to YAML, boots dnsdist sequentially on both,
// and compares their live /api/v1/servers/localhost snapshots.
func VerifyFile(inPath, dnsdistBin string, schema *Schema) (*VerifyResult, error) {
	if dnsdistBin == "" {
		var err error
		dnsdistBin, err = exec.LookPath("dnsdist")
		if err != nil {
			return nil, fmt.Errorf("dnsdist binary not found in PATH; install dnsdist, pass --dnsdist-bin, or run via Docker")
		}
	}
	raw, err := readInput(inPath)
	if err != nil {
		return nil, err
	}
	res, err := ConvertString(string(raw), inPath, schema)
	if err != nil {
		return nil, err
	}

	dir, err := os.MkdirTemp("", "dnsdist-verify-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	apiKey, err := randomHex(16)
	if err != nil {
		return nil, err
	}

	// 1. Snapshot original Lua config.
	origPort, err := freeLoopbackAddr()
	if err != nil {
		return nil, err
	}
	origLuaPath := filepath.Join(dir, "orig.lua")
	origLua := fmt.Sprintf("%s\nwebserver(%q)\nsetWebserverConfig({ acl={\"127.0.0.1/32\"}, apiKey=%q, hashPlaintextCredentials=true })\n",
		string(raw), origPort, apiKey)
	if err := os.WriteFile(origLuaPath, []byte(origLua), 0o600); err != nil {
		return nil, err
	}
	want, err := runAndSnapshot(dnsdistBin, origLuaPath, origPort, apiKey)
	if err != nil {
		return nil, fmt.Errorf("original Lua failed: %w", err)
	}

	// 2. Snapshot converted YAML (+ companion Lua when hybrid).
	convPort, err := freeLoopbackAddr()
	if err != nil {
		return nil, err
	}
	ymlDoc := map[string]any{}
	if res.YAML != "" {
		if err := yaml.Unmarshal([]byte(res.YAML), &ymlDoc); err != nil {
			return nil, fmt.Errorf("re-parse generated YAML: %w", err)
		}
	}
	ymlDoc["webserver"] = map[string]any{
		"listen_addresses":           []string{convPort},
		"acl":                        []string{"127.0.0.1/32"},
		"api_key":                    apiKey,
		"hash_plaintext_credentials": true,
	}
	ymlBytes, err := yaml.Marshal(ymlDoc)
	if err != nil {
		return nil, err
	}
	convYMLPath := filepath.Join(dir, "converted.yml")
	if err := os.WriteFile(convYMLPath, ymlBytes, 0o600); err != nil {
		return nil, err
	}
	if res.RemainingLua != "" {
		if err := os.WriteFile(filepath.Join(dir, "converted.lua"), []byte(res.RemainingLua), 0o600); err != nil {
			return nil, err
		}
	}
	got, err := runAndSnapshot(dnsdistBin, convYMLPath, convPort, apiKey)
	if err != nil {
		return nil, fmt.Errorf("converted YAML failed: %w", err)
	}

	diffs := CompareSnapshots(want, got)
	return &VerifyResult{Match: len(diffs) == 0, Diffs: diffs, Report: res.Report, Snapshot: want}, nil
}

func runAndSnapshot(dnsdistBin, cfgPath, addr, apiKey string) (*RuntimeSnapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, dnsdistBin, "--supervised", "-C", cfgPath)
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	url := "http://" + addr + "/api/v1/servers/localhost"
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		req.Header.Set("X-API-Key", apiKey)
		resp, err := client.Do(req)
		if err == nil {
			if resp.StatusCode == http.StatusOK {
				var body json.RawMessage
				err = json.NewDecoder(resp.Body).Decode(&body)
				_ = resp.Body.Close()
				if err == nil {
					return parseSnapshot(body)
				}
				lastErr = err
			} else {
				_ = resp.Body.Close()
				lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
			}
		} else {
			lastErr = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("timed out waiting for dnsdist API (%v): %s", lastErr, strings.TrimSpace(out.String()))
}

func freeLoopbackAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
