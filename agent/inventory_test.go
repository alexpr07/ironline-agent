package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func parseInventory(t *testing.T, raw string) *inventoryPolicy {
	t.Helper()
	var wire struct {
		Mode        string            `json:"mode"`
		BypassAllow bool              `json:"bypass_allow"`
		TCP         []json.RawMessage `json:"tcp"`
		UDP         []json.RawMessage `json:"udp"`
	}
	if err := json.Unmarshal([]byte(raw), &wire); err != nil {
		t.Fatal(err)
	}
	tcp, err := parsePortRanges(wire.TCP)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := parsePortRanges(wire.UDP)
	if err != nil {
		t.Fatal(err)
	}
	return &inventoryPolicy{Mode: wire.Mode, BypassAllow: wire.BypassAllow, TCP: tcp, UDP: udp}
}

func TestParsePortRanges(t *testing.T) {
	tcp, err := parsePortRanges([]json.RawMessage{json.RawMessage("22"), json.RawMessage("[40000,40100]")})
	if err != nil || len(tcp) != 2 || tcp[0] != (portRange{22, 22}) || tcp[1] != (portRange{40000, 40100}) {
		t.Fatalf("unexpected parse: %+v %v", tcp, err)
	}
	for _, bad := range []string{"0", "[40000,39999]", "[0,100]", "70000", `""`, "[22]"} {
		if _, err := parsePortRanges([]json.RawMessage{json.RawMessage(bad)}); err == nil {
			t.Errorf("accepted invalid port spec %s", bad)
		}
	}
}

func TestInventoryRulesetEnforce(t *testing.T) {
	inv := parseInventory(t, `{"mode":"enforce","tcp":[22,443,[40000,40100]],"udp":[53]}`)
	allow := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	script := ruleset(true, allow, inv)
	for _, want := range []string{
		"set inv_tcp { type inet_service; flags interval; auto-merge; elements = { 22, 443, 40000-40100 }; }",
		"set inv_udp { type inet_service; flags interval; auto-merge; elements = { 53 }; }",
		"chain inventory_in {",
		"iifname \"lo\" return",
		"tcp dport @inv_tcp return",
		"udp dport @inv_udp return",
		`log prefix "ironline:v1:invdrop "`,
		"jump inventory_in",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("missing %q in:\n%s", want, script)
		}
	}
	chainStart := strings.Index(script, "chain inventory_in {")
	chainEnd := strings.Index(script[chainStart:], "\n  }") + 1
	if !strings.Contains(script[chainStart:chainStart+chainEnd], "    drop\n") {
		t.Error("enforce+enforce must drop non-inventory traffic")
	}
	// Inventory governs the allowlist by default: no bypass without the flag.
	if strings.Contains(script[chainStart:chainStart+chainEnd], "@allow") {
		t.Error("bypass rendered without bypass_allow")
	}
	// The jump must precede the allowlist return inside the inbound chain.
	jump := strings.Index(script, "jump inventory_in")
	allowReturn := strings.Index(script, "ip saddr @allow4 return\n")
	if jump < 0 || allowReturn < 0 || jump > allowReturn {
		t.Error("inventory jump must come before allowlist returns")
	}
	// Forwarded/DNAT traffic stays out of scope.
	published := script[strings.Index(script, "chain published {"):]
	if strings.Contains(published, "inventory") {
		t.Error("published chain must not apply inventory")
	}
}

func TestInventoryRulesetMonitorNoDrop(t *testing.T) {
	inv := parseInventory(t, `{"mode":"enforce","tcp":[22],"udp":[]}`)
	if script := ruleset(false, nil, inv); strings.Contains(script, "    drop\n") &&
		strings.Contains(script[strings.Index(script, "chain inventory_in {"):], "    drop\n") {
		t.Error("agent in monitor must never drop for inventory")
	}
	invMonitor := parseInventory(t, `{"mode":"monitor","tcp":[22],"udp":[]}`)
	script := ruleset(true, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, invMonitor)
	chain := script[strings.Index(script, "chain inventory_in {"):]
	if strings.Contains(chain[:strings.Index(chain, "\n  }")], "    drop\n") {
		t.Error("inventory in monitor must not drop even when the agent enforces")
	}
	if !strings.Contains(chain, "invdrop") {
		t.Error("monitor mode must still log would-drops")
	}
}

func TestInventoryLockoutGuard(t *testing.T) {
	inv := parseInventory(t, `{"mode":"enforce","tcp":[],"udp":[53]}`)
	script := ruleset(true, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, inv)
	chain := script[strings.Index(script, "chain inventory_in {"):]
	if strings.Contains(chain[:strings.Index(chain, "\n  }")], "    drop\n") {
		t.Error("empty TCP inventory must never drop — ssh lockout guard")
	}
}

func TestInventoryBypassRendering(t *testing.T) {
	inv := parseInventory(t, `{"mode":"enforce","bypass_allow":true,"tcp":[22],"udp":[]}`)
	withAllow := ruleset(true, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, inv)
	if !strings.Contains(withAllow, "ip saddr @allow4 return") {
		t.Error("bypass must reference allow4 when v4 allow entries exist")
	}
	if strings.Contains(withAllow, "ip6 saddr @allow6 return") {
		t.Error("bypass must not reference allow6 when no v6 allow entries exist")
	}
	noAllow := ruleset(true, nil, inv)
	if strings.Contains(noAllow, "@allow4") || strings.Contains(noAllow, "@allow6") {
		t.Error("bypass references missing sets without allow entries — would fail to load")
	}
}

func TestInventoryDecoyUnionAndKey(t *testing.T) {
	inv := parseInventory(t, `{"mode":"enforce","tcp":[22,2222],"udp":[]}`)
	merged := withDecoys(inv, []uint16{2222, 2323})
	if len(merged.TCP) != 3 || merged.TCP[1] != (portRange{2222, 2222}) || merged.TCP[2] != (portRange{2323, 2323}) {
		t.Fatalf("decoy union broken: %+v", merged.TCP)
	}
	if len(inv.TCP) != 2 {
		t.Error("withDecoys must not mutate the original")
	}
	if inventoryKey(inv) == inventoryKey(merged) {
		t.Error("key must change with the port set")
	}
	other := parseInventory(t, `{"mode":"monitor","tcp":[22,2222],"udp":[]}`)
	if inventoryKey(inv) == inventoryKey(other) {
		t.Error("key must change with the mode")
	}
	if inventoryKey(nil) != "" {
		t.Error("nil inventory must have an empty key")
	}
}
