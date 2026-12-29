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
blackholeDomains:add(os.getenv("BLACKHOLE_DOMAIN"))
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

func TestRulesStaticSuffixMatchNodeToQNameSuffix(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
setLocal("0.0.0.0:53")
newServer({ address = "1.1.1.1:53", pool = "default" })
local blackholeDomains = makeSuffixMatchNode()
blackholeDomains:add("ads.example.com.")
blackholeDomains:add(newDNSName("tracker.example.com."))
addAction(SuffixMatchNodeRule(blackholeDomains, true), SpoofAction({"127.0.0.1", "::1"}, {ttl=3600}))
`
	res, err := ConvertString(src, "static_smn.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass || res.Report.CompatibilityPct != 100 {
		t.Fatalf("expected PASS 100%%, got %+v\n%s", res.Report, res.Report.FormatText())
	}
	for _, want := range []string{"type: QNameSuffix", "ads.example.com.", "tracker.example.com.", "quiet: true"} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("missing %q in YAML:\n%s", want, res.YAML)
		}
	}
	if ok, msg := ValidateWithDnsdist(t, res.YAML); !ok {
		t.Fatalf("dnsdist rejected static SuffixMatchNode YAML: %s\n%s", msg, res.YAML)
	}
}

func TestRulesNumericQTypeToTypeN(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}
	src := `addAction(OrRule({QTypeRule(10), QTypeRule(65399)}), DropAction())`
	res, err := ConvertString(src, "qtype_num.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	for _, want := range []string{"qtype: TYPE10", "qtype: TYPE65399"} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("missing %q in YAML:\n%s", want, res.YAML)
		}
	}
}
