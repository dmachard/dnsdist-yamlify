package yamlify

import (
	"strings"
	"testing"
)

func TestRuleHelpers(t *testing.T) {
	if !isNetmaskList([]any{"192.0.2.1", "2001:db8::/32"}) {
		t.Fatalf("expected valid IP/CIDR list to be recognized as netmask list")
	}
	if isNetmaskList([]any{"example.com"}) {
		t.Fatalf("expected domain name not to be recognized as netmask list")
	}
	if !isScalarType("String") || !isScalarType("u64") || isScalarType("Vec<String>") {
		t.Fatalf("unexpected isScalarType results")
	}
}

func TestRulesEdgeCasesValidWithDnsdist(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
setLocal("0.0.0.0:53")
rl = newRemoteLogger("192.168.1.20:6000")
addAction("example.com", SetTagAction("my_tag"))
addAction(makeRule("blockip.local.dev"), DropAction())
addAction(AllRule(), RemoteLogAction(rl, nil, {serverID="dnsdist_server"}))
addResponseAction(AllRule(), RemoteLogResponseAction(rl, nil, true, {serverID="dnsdist_server"}))
`
	res, err := ConvertString(src, "edges.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if ok, msg := ValidateWithDnsdist(t, res.YAML); !ok {
		t.Fatalf("dnsdist rejected edge-case YAML: %s\n%s", msg, res.YAML)
	}
}

func TestRulesDynamicSuffixMatchNodeStaysInLua(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
setLocal("0.0.0.0:53")
newServer({ address = "1.1.1.1:53", pool = "default" })
local blackholeDomains = newSuffixMatchNode()
blackholeDomains:add(newDNSName("ads.example.com."))
addAction(QNameSuffixRule(blackholeDomains, true), SpoofAction({"127.0.0.1", "::1"}, {ttl=3600}))
addAction(AllRule(), PoolAction("default"))
`
	res, err := ConvertString(src, "blackhole.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if strings.Contains(res.YAML, "blackholeDomains") {
		t.Fatalf("dynamic SuffixMatchNode variable leaked as literal suffix in YAML:\n%s", res.YAML)
	}
	if !strings.Contains(res.RemainingLua, "QNameSuffixRule(blackholeDomains") {
		t.Fatalf("expected QNameSuffixRule(blackholeDomains, ...) to stay in RemainingLua:\n%s", res.RemainingLua)
	}
	if ok, msg := ValidateWithDnsdistPair(t, res.YAML, res.RemainingLua); !ok {
		t.Fatalf("dnsdist rejected hybrid blackholeDomains pair: %s\n--- YAML ---\n%s\n--- LUA ---\n%s", msg, res.YAML, res.RemainingLua)
	}
}
