package yamlify

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestConvertAndCompatibilityRules(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Full PASS config (validates with real dnsdist)
	fullSrc := `
setLocal('0.0.0.0:53', { reusePort=true })
setACL("0.0.0.0/0")
controlSocket('127.0.0.1:5199')
setKey("Y2hhbmdlbWUtY2hhbmdlbWUtY2hhbmdlbWUtMTIzNDU=")
webserver("0.0.0.0:8080")
setWebserverConfig({ acl="0.0.0.0/0", apiKey="changeme", hashPlaintextCredentials=true })
setSecurityPollSuffix('')
newServer({address="1.1.1.1:53", pool="default"})
nmg = newNMG()
nmg:addMask("192.168.1.251/32")
addAction(NetmaskGroupRule(nmg, true, true), PoolAction("default"))
addAction(AllRule(), PoolAction("default"))
`
	res, err := ConvertString(fullSrc, "admin.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass || res.Report.CompatibilityPct != 100 {
		t.Fatalf("expected PASS 100%%, got %+v", res.Report)
	}
	if ok, msg := ValidateWithDnsdist(t, res.YAML); !ok {
		t.Fatalf("dnsdist rejected generated YAML: %s\n%s", msg, res.YAML)
	}

	// 2. Partial config must NEVER report PASS
	partialSrc := `
setLocal("0.0.0.0:53")
function customHook(dq) return DNSAction.None end
if true then setACL("0.0.0.0/0") end
addAction(AllRule(), LuaAction(customHook))
`
	pRes, err := ConvertString(partialSrc, "partial.lua", schema)
	if err != nil {
		t.Fatal(err)
	}
	if pRes.Report.Status != StatusPartial || len(pRes.Report.Issues) != 1 {
		t.Fatalf("expected PARTIAL with 1 issue (if), got %+v", pRes.Report)
	}

	// 3. Pure dynamic Lua -> FAIL
	fRes, err := ConvertString(`function maintenance() io.popen("id") end`, "dyn.lua", schema)
	if err != nil {
		t.Fatal(err)
	}
	if fRes.Report.Status != StatusFail || fRes.Report.CompatibilityPct != 0 {
		t.Fatalf("expected FAIL 0%%, got %+v", fRes.Report)
	}

	// 4. Incomplete newServer (missing address) must NEVER report PASS
	incRes, err := ConvertString(`newServer({ useProxyProtocol = true })`, "incomplete.lua", schema)
	if err != nil {
		t.Fatal(err)
	}
	if incRes.Report.Status == StatusPass {
		t.Fatalf("expected non-PASS for newServer missing address, got PASS")
	}

	// 5. CDB lookup_keys uses qname_keys
	cdbRes, err := ConvertString(`
kvs = newCDBKVStore("/etc/dnsdist/blocklist.cdb", 60)
addAction(KeyValueStoreLookupRule(kvs, KeyValueLookupKeyQName()), DropAction())
`, "cdb.lua", schema)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	_ = yaml.Unmarshal([]byte(cdbRes.YAML), &doc)
	lk := doc["key_value_stores"].(map[string]any)["lookup_keys"].(map[string]any)
	if _, ok := lk["qname_keys"]; !ok {
		t.Fatalf("expected qname_keys, got %#v", lk)
	}
}

func TestConvertLuaCallbackFunctionCode(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
setLocal("0.0.0.0:53")
fs = newFrameStreamTcpLogger("127.0.0.1:6000")

function alterQuery(dq, tap)
  tap:setExtra("hello")
end

function myHook(dq)
  return DNSAction.None
end

addAction(AllRule(), DnstapLogAction("dnsdist", fs, alterQuery))
addAction(AllRule(), LuaAction(myHook))
`
	res, err := ConvertString(src, "callbacks.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass {
		t.Fatalf("expected PASS when all Lua callbacks are embedded in YAML, got %s (issues: %+v)", res.Report.Status, res.Report.Issues)
	}
	if ok, msg := ValidateWithDnsdist(t, res.YAML); !ok {
		t.Fatalf("dnsdist rejected generated YAML with embedded function_code: %s\n%s", msg, res.YAML)
	}

	// An unreferenced custom Lua function must still prevent PASS
	orphanSrc := src + "\nfunction unusedHelper() return 1 end\n"
	oRes, err := ConvertString(orphanSrc, "orphan.lua", schema)
	if err != nil {
		t.Fatal(err)
	}
	if oRes.Report.Status != StatusPartial {
		t.Fatalf("expected PARTIAL when an unembedded custom function exists, got %s", oRes.Report.Status)
	}
}

func TestConvertHybridSplitValidWithDnsdist(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	// TimedIPSetRule + :slice() converts directly to YAML timed_ip_sets + TimedIPSet selector
	src := `
setLocal("0.0.0.0:53")
newServer({ address = "1.1.1.1:53", pool = "default" })
blockedIPs = TimedIPSetRule()
addAction(blockedIPs:slice(), DropAction())
addAction(AllRule(), PoolAction("default"))
`
	res, err := ConvertString(src, "timed.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass {
		t.Fatalf("expected PASS for TimedIPSetRule + :slice(), got %s (issues: %+v)", res.Report.Status, res.Report.Issues)
	}
	if ok, msg := ValidateWithDnsdist(t, res.YAML); !ok {
		t.Fatalf("dnsdist rejected TimedIPSet YAML: %s\n%s", msg, res.YAML)
	}

	// Real hybrid split: unsupported Lua construct stays in RemainingLua and validates as pair
	hybridSrc := `
setLocal("0.0.0.0:53")
newServer({ address = "1.1.1.1:53", pool = "default" })
declareMetric("custom_hits", "counter", "hits")
addAction(AllRule(), PoolAction("default"))
`
	hRes, err := ConvertString(hybridSrc, "hybrid.lua", schema)
	if err != nil {
		t.Fatal(err)
	}
	if hRes.RemainingLua == "" {
		t.Fatalf("expected non-empty RemainingLua for declareMetric")
	}
	if ok, msg := ValidateWithDnsdistPair(t, hRes.YAML, hRes.RemainingLua); !ok {
		t.Fatalf("dnsdist rejected hybrid YAML+Lua pair: %s\n--- YAML ---\n%s\n--- LUA ---\n%s", msg, hRes.YAML, hRes.RemainingLua)
	}

	// Dynamic logger (address from runtime variable) stays in RemainingLua instead of emitting broken YAML
	dynLogger := `
setLocal("0.0.0.0:53")
local f = io.popen("/bin/hostname")
local host = f:read("*a") or "dnsdist"
f:close()
fstl = newFrameStreamTcpLogger(host .. ":6000")
addAction(AllRule(), DnstapLogAction(host, fstl))
`
	dRes, err := ConvertString(dynLogger, "dyn_logger.lua", schema)
	if err != nil {
		t.Fatal(err)
	}
	if dRes.Report.Status != StatusPartial || dRes.RemainingLua == "" {
		t.Fatalf("expected PARTIAL with RemainingLua for dynamic logger, got %+v", dRes.Report)
	}
	if ok, msg := ValidateWithDnsdistPair(t, dRes.YAML, dRes.RemainingLua); !ok {
		t.Fatalf("dnsdist rejected dynamic logger hybrid pair: %s\n--- YAML ---\n%s\n--- LUA ---\n%s", msg, dRes.YAML, dRes.RemainingLua)
	}
}

func TestConvertFromHTTPURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`setLocal("0.0.0.0:53")` + "\n"))
	}))
	defer srv.Close()

	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}
	res, err := ConvertFile(srv.URL+"/config.lua", schema)
	if err != nil || res.Report.Status != StatusPass {
		t.Fatalf("ConvertFile(HTTP): err=%v res=%+v", err, res)
	}
	got := toRawURL("https://github.com/dmachard/dnsdist-config-examples/blob/main/lua/admin_config.lua")
	want := "https://raw.githubusercontent.com/dmachard/dnsdist-config-examples/main/lua/admin_config.lua"
	if got != want {
		t.Fatalf("toRawURL: got %q, want %q", got, want)
	}
}

func TestPreserveCommentsInYAMLAndLua(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
-- bind on ip any
setLocal("0.0.0.0:53", { reusePort = true })

-- allow all clients
setACL("0.0.0.0/0")

-- backend resolvers
newServer({ address = "1.1.1.1:53", pool = "default" })

-- helper for lua
function myHelper(x)
  return x
end

-- default routing rule
addAction(AllRule(), PoolAction("default"))
`
	res, err := ConvertString(src, "comments.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	for _, want := range []string{"# bind on ip any", "# allow all clients", "# backend resolvers", "# default routing rule"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("expected comment %q in YAML:\n%s", want, res.YAML)
		}
	}
	if !strings.Contains(res.RemainingLua, "-- helper for lua") {
		t.Errorf("expected Lua comment preserved in RemainingLua:\n%s", res.RemainingLua)
	}
	if ok, msg := ValidateWithDnsdistPair(t, res.YAML, res.RemainingLua); !ok {
		t.Fatalf("dnsdist rejected commented YAML+Lua: %s\n%s", msg, res.YAML)
	}
}

func TestConvertDoTDoHBackendsAndPolicyValidWithDnsdist(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
setLocal("0.0.0.0:53")
newServer({ address = "1.1.1.1:853", tls = "openssl", subjectName = "cloudflare-dns.com", validateCertificates = true })
newServer({ address = "1.1.1.1:443", tls = "openssl", dohPath = "/dns-query", subjectName = "cloudflare-dns.com" })
setServerPolicy(roundrobin)
addAction(QTypeRule(DNSQType.AAAA), RCodeAction(DNSRCode.NXDOMAIN))
addAction(MaxQPSIPRule(50), DropAction())
`
	res, err := ConvertString(src, "dox_policy.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass {
		t.Fatalf("expected PASS, got %+v", res.Report)
	}
	for _, want := range []string{"protocol: DoT", "protocol: DoH", "provider: openssl", "subject_name: cloudflare-dns.com", "validate_certificate: true", "path: /dns-query", "default_policy: roundrobin"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("expected %q in YAML:\n%s", want, res.YAML)
		}
	}
	if ok, msg := ValidateWithDnsdist(t, res.YAML); !ok {
		t.Fatalf("dnsdist rejected DoT/DoH/policy YAML: %s\n%s", msg, res.YAML)
	}
}

func TestDynBlockRulesGroupAndBPFFilter(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
local dbr = dynBlockRulesGroup()
dbr:setMasks(24, 64, 0)
dbr:excludeRange({"127.0.0.0/8", "::1/128"})
dbr:excludeDomain({"internal.example."})
dbr:setQueryRate(30, 10, "Exceeded query rate", 60)
dbr:setRCodeRate(DNSRCode.SERVFAIL, 20, 10, "Exceeded ServFail rate", 60, DNSAction.Refused)
dbr:setQTypeRate(DNSQType.ANY, 5, 10, "Exceeded ANY rate", 60, DNSAction.Drop)
dbr:setResponseByteRate(10000, 10, "Exceeded resp byte rate", 60)
dbr:setAllowedRCodesRatio({DNSRCode.NOERROR, DNSRCode.NXDOMAIN}, 0.25, 10, "Too many non-allowed RCodes", 60, 100)

local bpf = newBPFFilter({ ipv4MaxItems = 1024, ipv6MaxItems = 1024, qnamesMaxItems = 512, external = false })
setDefaultBPFFilter(bpf)
`
	res, err := ConvertString(src, "dbr_bpf.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass || res.Report.CompatibilityPct != 100 {
		t.Fatalf("expected PASS 100%%, got %+v\n%s", res.Report, res.Report.FormatText())
	}
	for _, want := range []string{
		"dynamic_rules:",
		"type: query-rate",
		"type: rcode-rate",
		"rcode: SERVFAIL",
		"type: qtype-rate",
		"qtype: ANY",
		"type: response-byte-rate",
		"type: allowed-rcodes-ratio",
		"- NOERROR",
		"- NXDOMAIN",
		"ebpf:",
		"max_entries: 1024",
		"max_entries: 512",
		"external: false",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("missing %q in YAML:\n%s", want, res.YAML)
		}
	}
	if ok, msg := ValidateWithDnsdist(t, res.YAML); !ok {
		t.Fatalf("dnsdist rejected dynBlock/eBPF YAML: %s\n%s", msg, res.YAML)
	}
}

func TestSpoofSVCAndNewSVCRecordParameters(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
local ns2_svc = {
  newSVCRecordParameters(1, "dot.example.com.", { alpn = {"dot"}, port = 853, ipv4hint = {"192.0.2.1"}, noDefaultAlpn = true }),
  newSVCRecordParameters(2, "doh.example.com.", { alpn = {"h2"}, port = 443, dohpath = "/dns-query{?dns}" })
}
addAction(QTypeRule(DNSQType.HTTPS), SpoofSVCAction(ns2_svc))
`
	res, err := ConvertString(src, "svc.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass || res.Report.CompatibilityPct != 100 {
		t.Fatalf("expected PASS 100%%, got %+v\n%s", res.Report, res.Report.FormatText())
	}
	for _, want := range []string{
		"type: SpoofSVC",
		"target: dot.example.com.",
		"port: 853",
		"no_default_alpn: true",
		"target: doh.example.com.",
		"key: dohpath",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("missing %q in YAML:\n%s", want, res.YAML)
		}
	}
	if ok, msg := ValidateWithDnsdist(t, res.YAML); !ok {
		t.Fatalf("dnsdist rejected SpoofSVC YAML: %s\n%s", msg, res.YAML)
	}
}

func TestRemainingLuaKeepsDepsAndMultilineCall(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
local stateDir = "/var/lib/dnsdist"
local certPath = stateDir .. "/resolver.cert"
local unusedVar = "not-needed"

setACL({"0.0.0.0/0"})
newServer({address="8.8.8.8", name="upstream"})

generateDNSCryptCertificate(
  certPath,
  43200,
  DNSCryptExchangeVersion.VERSION2
)
`
	res, err := ConvertString(src, "dnscrypt.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPartial {
		t.Fatalf("expected PARTIAL, got %+v", res.Report)
	}
	if !strings.Contains(res.RemainingLua, `local stateDir = "/var/lib/dnsdist"`) {
		t.Fatalf("expected transitive dep stateDir in RemainingLua:\n%s", res.RemainingLua)
	}
	if !strings.Contains(res.RemainingLua, `local certPath = stateDir .. "/resolver.cert"`) {
		t.Fatalf("expected certPath in RemainingLua:\n%s", res.RemainingLua)
	}
	if strings.Contains(res.RemainingLua, "unusedVar") {
		t.Fatalf("expected unusedVar to be omitted from RemainingLua:\n%s", res.RemainingLua)
	}
	if !strings.Contains(res.RemainingLua, "DNSCryptExchangeVersion.VERSION2\n)") {
		t.Fatalf("expected full multiline call in RemainingLua:\n%s", res.RemainingLua)
	}
}

func TestHighAndMediumPriorityFeatures(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
addDNSCryptBind("0.0.0.0:8443", "2.dnscrypt-cert.example.com", "/etc/dnsdist/resolver.cert", "/etc/dnsdist/resolver.key", { reusePort = true, maxConcurrentTCPConnections = 250 })
local dohResp = newDOHResponseMapEntry("^/health$", 200, "OK", { ["Content-Type"] = "text/plain" })
addDOHLocal("0.0.0.0:443", "/etc/dnsdist/cert.pem", "/etc/dnsdist/key.pem", {"/dns-query"}, { responsesMap = { dohResp } })
carbonServer("192.0.2.10:2003", "dnsdist-1", 30, "dnsdist", "edge")
local lmdb = newLMDBKVStore("/var/lib/dnsdist/lmdb", "db", true)
local geo = newMMDB("/var/lib/dnsdist/GeoLite2.mmdb", true)
local geoKvs = newMMDBKVStore(geo, "country")
local otlp = newOtlpLogger("http://127.0.0.1:4318/v1/logs", { interval = 5 })
local xsk0 = newXsk("eth0", 4, 4096)
setStructuredLogging(true, { backend = "systemd-journal" })
function customLB(servers, dq) return servers[1] end
setServerPolicyLua("myLB", customLB)
setPoolServerPolicyLua("poolLB", customLB, "auth")
local qset = newDNSNameSet()
qset:add("blocked.example.com.")
addAction(QNameSetRule(qset), DropAction())
setDynBlocksAction(DNSAction.Refused)
function qcountFilter(dq) return true end
setQueryCountFilter(qcountFilter)
`
	res, err := ConvertString(src, "advanced.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass || res.Report.CompatibilityPct != 100 {
		t.Fatalf("expected PASS 100%%, got %+v\n%s", res.Report, res.Report.FormatText())
	}
	for _, want := range []string{
		"protocol: DNSCrypt",
		"provider_name: 2.dnscrypt-cert.example.com",
		"max_concurrent_connections: 250",
		"expression: ^/health$",
		"address: 192.0.2.10:2003",
		"database_name: db",
		"file_name: /var/lib/dnsdist/GeoLite2.mmdb",
		"mmdb: geo",
		"otlp_loggers:",
		"interface: eth0",
		"backend: systemd-journal",
		"default_policy: myLB",
		"custom_policies:",
		"type: QNameSet",
		"default_action: Refused",
		"filter_function_code:",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("missing %q in YAML:\n%s", want, res.YAML)
		}
	}
}

func TestTransitiveHelperFunctionsEmbeddedInFunctionCode(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
local function makeTag(qname)
  return "id:" .. qname
end
local function enrich(dq)
  return makeTag(dq.qname:toString())
end
function onQuery(dq)
  dq:setTag("uid", enrich(dq))
  return DNSAction.None
end
addAction(AllRule(), LuaAction(onQuery))
`
	res, err := ConvertString(src, "helpers.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass || res.Report.CompatibilityPct != 100 {
		t.Fatalf("expected PASS 100%%, got %+v\n%s", res.Report, res.Report.FormatText())
	}
	if res.RemainingLua != "" {
		t.Fatalf("expected empty RemainingLua, got:\n%s", res.RemainingLua)
	}
	for _, want := range []string{"function makeTag(qname)", "function enrich(dq)", "function onQuery(dq)", "return onQuery"} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("missing %q in YAML:\n%s", want, res.YAML)
		}
	}
}

func TestFunctionCodeEmbedsReferencedVarsAndObjects(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
local blocking_duration = 60
local unused_var = 999
local blackholeDomains = newSuffixMatchNode()
blackholeDomains:add("ads.example.com.")

function onQuery(dq)
  if blackholeDomains:check(dq.qname) then
    infolog("duration=" .. blocking_duration)
    return DNSAction.Drop
  end
  return DNSAction.None
end

addAction(AllRule(), LuaAction(onQuery))
`
	res, err := ConvertString(src, "fn_vars.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass || res.Report.CompatibilityPct != 100 {
		t.Fatalf("expected PASS 100%%, got %+v\n%s", res.Report, res.Report.FormatText())
	}
	for _, want := range []string{
		"local blocking_duration = 60",
		"local blackholeDomains = newSuffixMatchNode()",
		`blackholeDomains:add("ads.example.com.")`,
		"return onQuery",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("missing %q in YAML:\n%s", want, res.YAML)
		}
	}
	if strings.Contains(res.YAML, "unused_var") {
		t.Fatalf("unused_var should not be embedded in YAML:\n%s", res.YAML)
	}
}

func TestBackendHostnameDynamicResolverStaysInRemainingLua(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}

	src := `
setLocal("0.0.0.0:53", {})
pool_resolv = "resolvers"
resolver = require 'dnsdist-resolver'
resolver.servers['dns.google'] = {pool=pool_resolv}
resolver.servers['one.one.one.one'] = {pool=pool_resolv}
maintenance = resolver.maintenance
addAction(AllRule(), PoolAction(pool_resolv))
`
	res, err := ConvertString(src, "backend_hostname.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPartial {
		t.Fatalf("expected PARTIAL, got %+v", res.Report)
	}
	for _, want := range []string{
		`pool_resolv = "resolvers"`,
		`resolver = require 'dnsdist-resolver'`,
		`resolver.servers['dns.google'] = {pool=pool_resolv}`,
		`resolver.servers['one.one.one.one'] = {pool=pool_resolv}`,
		`maintenance = resolver.maintenance`,
	} {
		if !strings.Contains(res.RemainingLua, want) {
			t.Fatalf("missing %q in RemainingLua:\n%s", want, res.RemainingLua)
		}
	}
}

func TestAddACLPreservesDefaultACL(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}
	res, err := ConvertString(`addACL('::/0')`, "acl.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	for _, want := range []string{"127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16", "::1/128", "::/0"} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("missing %q in YAML:\n%s", want, res.YAML)
		}
	}
}

func TestRemainingSchemaMappings(t *testing.T) {
	schema, err := LoadSchema()
	if err != nil {
		t.Fatal(err)
	}
	src := `
setAPIWritable(true, "/etc/dnsdist/api")
setOpenTelemetryInternalTrace("all", {"otlp1"}, 100)
newServer({ address = "1.1.1.1:53", checkInterval = 5, maxCheckFailures = 3, autoUpgrade = true, tcpConnectTimeout = 2 })
local kvs = newCDBKVStore("/etc/dnsdist/blocklist.cdb", 3600)
addAction(KeyValueStoreLookupRule(kvs, KeyValueLookupKeySuffix(2, false)), DropAction())
addAction(KeyValueStoreLookupRule(kvs, KeyValueLookupKeyTag("policy")), DropAction())
`
	res, err := ConvertString(src, "remaining.lua", schema)
	if err != nil {
		t.Fatalf("ConvertString: %v", err)
	}
	if res.Report.Status != StatusPass || res.Report.CompatibilityPct != 100 {
		t.Fatalf("expected PASS 100%%, got %+v\n%s", res.Report, res.Report.FormatText())
	}
	for _, want := range []string{
		"api_read_write: true",
		"api_configuration_directory: /etc/dnsdist/api",
		"internal_tracing:",
		"health_checks:",
		"max_failures: 3",
		"auto_upgrade:",
		"connect_timeout: 2",
		"suffix_keys:",
		"minimum_labels: 2",
		"tag_keys:",
		"tag: policy",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("missing %q in YAML:\n%s", want, res.YAML)
		}
	}
}

func ValidateWithDnsdist(t *testing.T, yamlContent string) (bool, string) {
	t.Helper()
	return ValidateWithDnsdistPair(t, yamlContent, "")
}

func ValidateWithDnsdistPair(t *testing.T, yamlContent, luaContent string) (bool, string) {
	t.Helper()
	if _, err := exec.LookPath("dnsdist"); err != nil {
		if os.Getenv("REQUIRE_DNSDIST") == "1" {
			return false, "dnsdist binary not found in PATH"
		}
		t.Log("skipping dnsdist --check-config (dnsdist not installed)")
		return true, ""
	}
	dir, err := os.MkdirTemp("", "dnsdist-yamlify-*")
	if err != nil {
		return false, err.Error()
	}
	defer os.RemoveAll(dir)

	ymlPath := filepath.Join(dir, "dnsdist.yml")
	if err := os.WriteFile(ymlPath, []byte(yamlContent), 0o644); err != nil {
		return false, err.Error()
	}
	if strings.TrimSpace(luaContent) != "" {
		if err := os.WriteFile(filepath.Join(dir, "dnsdist.lua"), []byte(luaContent), 0o644); err != nil {
			return false, err.Error()
		}
	}
	out, err := exec.Command("dnsdist", "--check-config", "-C", ymlPath).CombinedOutput()
	if err != nil {
		return false, strings.TrimSpace(string(out))
	}
	return true, ""
}
