package yamlify

import (
	"strings"
	"testing"
)

func TestParseAndCompareSnapshots(t *testing.T) {
	luaJSON := []byte(`{
		"acl": ["192.0.2.0/24", "127.0.0.1/32"],
		"servers": [{"name":"s1","address":"127.0.0.1:5301","weight":1,"order":1,"pools":["b","a"]}],
		"rules": [{"name":"log","rule":"All","action":"remote log as dnstap to FrameStreamLogger to 127.0.0.1:6000 (123 frames sent, 0 dropped, 0 permanent failures)"}],
		"response-rules": [{"name":"r1","rule":"All","action":"log response"}]
	}`)
	yamlJSON := []byte(`{
		"acl": ["127.0.0.1/32", "192.0.2.0/24"],
		"servers": [{"name":"s1","address":"127.0.0.1:5301","weight":1,"order":1,"pools":["a","b"]}],
		"rules": [{"name":"log","rule":"All","action":"remote log as dnstap to FrameStreamLogger to 127.0.0.1:6000 (456 frames sent, 2 dropped, 0 permanent failures)"}],
		"response-rules": [{"name":"r1","rule":"All","action":"log response"}]
	}`)
	want, err := parseSnapshot(luaJSON)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseSnapshot(yamlJSON)
	if err != nil {
		t.Fatal(err)
	}
	if diffs := CompareSnapshots(want, got); len(diffs) != 0 {
		t.Fatalf("expected no diffs, got %v", diffs)
	}

	got.Rules[0].Action = "drop"
	diffs := CompareSnapshots(want, got)
	if len(diffs) != 1 || !strings.Contains(diffs[0], "rules[0]") {
		t.Fatalf("expected 1 rule diff, got %v", diffs)
	}
}
