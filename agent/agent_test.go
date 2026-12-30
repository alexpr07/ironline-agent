package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSampleSanitizationAndAggregation(t *testing.T) {
	b := newBucket()
	for _, line := range []string{
		"warning ironline:v1:in IN=ens5 SRC=8.8.8.8 DST=10.0.0.5 PROTO=TCP SPT=123 DPT=22",
		"ironline:v1:in IN=ens5 SRC=8.8.8.8 DST=10.0.0.5 PROTO=TCP SPT=124 DPT=22",
		"ironline:v1:out OUT=ens5 SRC=10.0.0.5 DST=2606:4700:0000:0::1111 PROTO=UDP SPT=12 DPT=53",
		"ironline:v1:out OUT=ens5 SRC=10.0.0.5 DST=192.168.0.2 PROTO=UDP SPT=12 DPT=53",
		"ironline:v1:out OUT=ens5 SRC=10.0.0.5 DST=2001::2 PROTO=UDP SPT=12 DPT=53",
		"unrelated kernel notice",
	} {
		if record, ok := parseSample(line); ok {
			b.add(record, nil)
		}
	}
	data := b.report("monitor")
	if len(data.ID) != 32 || data.Inbound != 2 || data.Outbound != 3 || data.Omitted != 2 || len(data.Peers) != 2 {
		t.Fatalf("wrong aggregate: %+v", data)
	}
	for _, record := range data.Peers {
		if record.Ports != 1 || (record.Direction == "in" && record.IP != "8.8.8.8") ||
			(record.Direction == "out" && record.IP != "2606:4700::1111") {
			t.Fatalf("wrong peer: %+v", record)
		}
	}
}

func TestFloodPeerSurvivesSampleCapAndAllowlist(t *testing.T) {
	b := newBucket()
	for i := 1; i <= 70; i++ {
		ip := netip.AddrFrom4([4]byte{9, 9, 9, byte(i)})
		for _, port := range []uint16{22, 80} {
			b.add(sample{ip: ip, direction: "in", port: port}, nil)
		}
	}
	allow := []netip.Prefix{netip.MustParsePrefix("2606:4700::/32")}
	for i := 0; i < 300; i++ {
		b.add(sample{ip: netip.MustParseAddr("8.8.8.8"), direction: "in", port: 443}, allow)
		b.add(sample{ip: netip.MustParseAddr("2606:4700::1234"), direction: "in", port: 443}, allow)
	}
	r := b.report("enforce")
	if r.Inbound != 740 || r.Omitted != 314 || len(r.Peers) != 64 ||
		r.Peers[0] != (peer{"8.8.8.8", "in", 300, 1}) {
		t.Fatalf("single-port flood was lost or trusted peer was reported: %+v", r)
	}
}

func TestInboundKernelGuards(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	var script string
	fw := nft{func(_ context.Context, text string, _ ...string) error {
		script = text
		return nil
	}}
	if err := fw.setup(context.Background(), config{enforce: true, allow: allow}, nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"type filter hook input priority filter - 5; policy accept;",
		"meta l4proto tcp ct state invalid drop",
		"tcp dport { 22, 80, 443 } tcp flags & (syn | ack) == syn jump inbound_meter",
		"type ipv4_addr . inet_service; flags dynamic,timeout; timeout 30s; size 16384;",
		"type ipv6_addr . inet_service; flags dynamic,timeout; timeout 30s; size 16384;",
		"flags interval; auto-merge; elements = { 198.51.100.0/24 };",
		"flags interval; auto-merge; elements = { 2001:db8::/32 };",
		"update @flood4 { ip saddr . tcp dport limit rate over 50/second burst 100 packets } counter drop",
		"update @flood6 { ip6 saddr . tcp dport limit rate over 50/second burst 100 packets } counter drop",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("missing %q", want)
		}
	}
	meter := strings.Index(script, "jump inbound_meter")
	for _, before := range []string{`iifname "lo" return`, "ip saddr @allow4 return", "ip6 saddr @allow6 return"} {
		if i := strings.Index(script, before); i < 0 || i >= meter {
			t.Errorf("missing meter exemption before packet evaluation: %s", before)
		}
	}
	logging := strings.Index(script, `log prefix "ironline:v1:in "`)
	jump := strings.Index(script, "jump inbound_meter")
	if logging < 0 || logging >= jump {
		t.Error("inbound telemetry must be sampled before local rate drops")
	}
	monitor := ruleset(false, allow, nil)
	if strings.Contains(monitor, " drop") || strings.Contains(monitor, "inbound_meter") {
		t.Error("monitor mode enabled kernel drops")
	}
}

func TestNativeNFTRuleset(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("IRONLINE_TEST_NATIVE_NFT") != "1" {
		t.Skip("opt in on a disposable Linux VM with nft and network namespace privileges")
	}
	for _, enforce := range []bool{false, true} {
		cmd := exec.Command("unshare", "-n", "nft", "--check", "-f", "-")
		cmd.Stdin = strings.NewReader(ruleset(enforce, []netip.Prefix{
			netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32"),
		}, nil))
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("native rule check (enforce=%t): %v: %s", enforce, err, output)
		}
	}
}

func TestPolicyAndNFTTransactions(t *testing.T) {
	fingerprint := strings.Repeat("a", 64)
	list := []indicator{
		{"8.8.8.8", "in", fingerprint, "shared", 25},
		{"8.8.8.8", "in", fingerprint, "account", 26},
		{"9.9.9.9", "out", fingerprint, "account", 25},
		{"8.8.4.4", "out", fingerprint, "account", 1},
		{"4.4.4.4", "out", fingerprint, "account", 25},
		{"2001:4860:4860::8888", "out", fingerprint, "account", 25},
	}
	applied := filterPolicy(list, []netip.Prefix{netip.MustParsePrefix("9.9.9.0/24")},
		[]netip.Addr{netip.MustParseAddr("4.4.4.4")}, 2100*time.Millisecond)
	if len(applied) != 2 || applied[0].TTL != 22 {
		t.Fatalf("invalid protected/expired targets: %+v", applied)
	}
	var calls []string
	fw := nft{func(_ context.Context, script string, args ...string) error {
		calls = append(calls, strings.Join(args, " ")+"\n"+script)
		return nil
	}}
	ctx := context.Background()
	if err := fw.setup(ctx, config{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := fw.replace(ctx, applied); err != nil {
		t.Fatal(err)
	}
	if err := fw.cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 5 || !strings.Contains(calls[1], "delete table inet ironline\ntable inet ironline") ||
		!strings.Contains(calls[1], "hook input") || !strings.Contains(calls[1], "hook output") ||
		strings.Count(calls[2], "flush set inet ironline") != 4 ||
		!strings.Contains(calls[2], "in4 { 8.8.8.8 timeout 22s }") ||
		!strings.Contains(calls[2], "out6 { 2001:4860:4860::8888 timeout 22s }") ||
		calls[4] != "delete table inet ironline\n" {
		t.Fatalf("wrong nft transactions: %q", calls)
	}
}

func TestSharedSubnetRules(t *testing.T) {
	policy := remotePolicy{
		SharedSubnets: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24"), netip.MustParsePrefix("9.9.9.0/24"),
			netip.MustParsePrefix("4.4.4.0/24"), netip.MustParsePrefix("4.2.2.0/24")},
		Rules: []networkRule{{netip.MustParsePrefix("4.4.0.0/16"), "allow", "out"}},
	}
	local := []netip.Prefix{netip.MustParsePrefix("9.9.9.23/32")}
	rules := subnetRules(policy, local, []netip.Addr{netip.MustParseAddr("4.2.2.15")})
	script := ruleset(true, local, nil, rules...)
	if len(rules) != 1 || !strings.Contains(script, "set deny4 { type ipv4_addr; flags interval; auto-merge; elements = { 8.8.8.0/24 }; }") ||
		!strings.Contains(script, "ip saddr @deny4 drop") || strings.Contains(script, "ip daddr @deny4 drop") {
		t.Fatalf("unexpected shared subnet rules: %+v\n%s", rules, script)
	}
}

func TestPublishedPortsRuleset(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}
	custom := []networkRule{{netip.MustParsePrefix("9.9.9.0/24"), "deny", "in"}}
	for _, enforce := range []bool{false, true} {
		script := ruleset(enforce, allow, nil, custom...)
		before, published, ok := strings.Cut(script, "chain published {")
		if !ok || !strings.Contains(before, "ct direction original ct status dnat jump published") ||
			!strings.Contains(published, `log prefix "ironline:v1:in "`) || strings.Contains(published, "daddr") {
			t.Fatalf("unexpected published-port chain: %s", script)
		}
		if !enforce {
			if strings.Contains(published, " drop") {
				t.Fatal("Monitor must not drop forwarded traffic")
			}
			continue
		}
		allowIndex, denyIndex := strings.Index(published, "ip saddr @allow4 return"), strings.Index(published, "ip saddr @deny4 drop")
		if allowIndex < 0 || denyIndex <= allowIndex || !strings.Contains(published, "ip saddr @in4 drop") ||
			!strings.Contains(published, "ip6 saddr @in6 drop") {
			t.Fatal("published chain should honor allow before IPv4/IPv6 deny sets")
		}
	}
}

func TestAgentHTTP(t *testing.T) {
	state := make(chan string, 1)
	auth := strings.Repeat("A", 43)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+auth || r.Header.Get("X-IronLine-Host") != strings.Repeat("a", 64) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/agent/telemetry":
			var item report
			if json.NewDecoder(r.Body).Decode(&item) != nil || item.Mode != "monitor" || len(item.ID) != 32 || item.Peers == nil {
				http.Error(w, "bad sample", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
		case "GET /api/agent/policy":
			if r.Header.Get("X-IronLine-Shared-Threats") != "1" {
				http.Error(w, "missing capability", http.StatusBadRequest)
				return
			}
			switch <-state {
			case "valid":
				fmt.Fprintf(w, `{"entitled":true,"desired_mode":"enforce","indicators":[{"ip":"8.8.8.8","direction":"in","source":"account","fingerprint":"%s","ttl":22}],"custom_rules":[{"kind":"ip","action":"deny","direction":"out","value":"203.0.113.0/24"}],"shared_subnets":[{"cidr":"8.8.8.0/24","direction":"in","ttl":1209600}],"malware_hashes":["%s"]}`, strings.Repeat("a", 64), strings.Repeat("b", 64))
			case "inventory":
				fmt.Fprint(w, `{"entitled":true,"desired_mode":"enforce","indicators":[],"inventory":{"mode":"enforce","bypass_allow":true,"tcp":[22,443,[40000,40100]],"udp":[53]}}`)
			case "invalid-inventory":
				fmt.Fprint(w, `{"entitled":true,"desired_mode":"enforce","indicators":[],"inventory":{"mode":"enforce","tcp":[0],"udp":[]}}`)
			case "invalid-subnet":
				fmt.Fprint(w, `{"entitled":true,"desired_mode":"enforce","indicators":[],"shared_subnets":[{"cidr":"8.8.8.1/24","direction":"in","ttl":60}]}`)
			case "invalid-hash":
				fmt.Fprint(w, `{"entitled":true,"desired_mode":"enforce","indicators":[],"malware_hashes":["bad"]}`)
			case "invalid":
				fmt.Fprint(w, `{"entitled":true,"desired_mode":"enforce","indicators":[{"ip":"127.0.0.1"}]}`)
			case "revoked":
				w.WriteHeader(http.StatusUnauthorized)
			case "mismatch":
				w.WriteHeader(http.StatusConflict)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer remote.Close()
	api := client{base: remote.URL, token: auth, host: strings.Repeat("a", 64), http: remote.Client()}
	ctx := context.Background()
	if err := api.submit(ctx, newBucket().report("monitor")); err != nil {
		t.Fatal(err)
	}
	state <- "valid"
	if policy, err := api.policy(ctx); err != nil || policy.Mode != "enforce" || len(policy.Indicators) != 1 || len(policy.Rules) != 1 ||
		len(policy.SharedSubnets) != 1 || len(policyProfile(policy.Mode, config{}, policy, nil, time.Now()).malwareHashes) != 1 {
		t.Fatalf("valid policy rejected: %v %v", policy, err)
	}
	state <- "inventory"
	if policy, err := api.policy(ctx); err != nil || policy.Inventory == nil || policy.Inventory.Mode != "enforce" ||
		!policy.Inventory.BypassAllow || len(policy.Inventory.TCP) != 3 || policy.Inventory.TCP[2] != (portRange{40000, 40100}) ||
		len(policy.Inventory.UDP) != 1 {
		t.Fatalf("inventory policy rejected: %+v %v", policy.Inventory, err)
	}
	state <- "invalid"
	if _, err := api.policy(ctx); err == nil {
		t.Fatal("malformed policy accepted")
	}
	state <- "invalid-inventory"
	if _, err := api.policy(ctx); err == nil {
		t.Fatal("malformed inventory accepted")
	}
	for _, invalid := range []string{"invalid-subnet", "invalid-hash"} {
		state <- invalid
		if _, err := api.policy(ctx); err == nil {
			t.Fatalf("malformed policy accepted: %s", invalid)
		}
	}
	state <- "revoked"
	if policy, err := api.policy(ctx); err != nil || policy.Mode != "off" {
		t.Fatalf("revocation did not turn off policy: %v %v", policy, err)
	}
	state <- "mismatch"
	if policy, err := api.policy(ctx); err != nil || policy.Mode != "off" {
		t.Fatalf("host mismatch did not turn off policy: %v %v", policy, err)
	}
}

func TestHostIdentityAndModeTransitions(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	h, err := hostIdentity(id+"\n", "original")
	rotated, _ := hostIdentity(id, "rotated")
	if err != nil || !fingerprintPattern.MatchString(h) || h == rotated || strings.Contains(h, id) {
		t.Fatal("host identity must be token-scoped without exposing the machine ID")
	}
	if _, err := hostIdentity("invalid", "original"); err == nil {
		t.Fatal("accepted invalid machine ID")
	}
	var commands, scripts []string
	fw := nft{func(_ context.Context, script string, args ...string) error {
		commands = append(commands, strings.Join(args, " "))
		scripts = append(scripts, script)
		return nil
	}}
	state := firewallState{mode: "off"}
	ctx := context.Background()
	desired := remotePolicy{Mode: "enforce", Rules: []networkRule{
		{netip.MustParsePrefix("203.0.113.0/24"), "deny", "in"},
		{netip.MustParsePrefix("203.0.113.8/32"), "allow", "in"},
		{netip.MustParsePrefix("2001:db8::/32"), "deny", "out"},
	}}
	if err := state.apply(ctx, fw, config{}, desired, nil, 0); err != nil || state.mode != "monitor" {
		t.Fatalf("enforced without a management allowlist: %v %v", state.mode, err)
	}
	state.mode = "off"
	booted := config{allow: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}, bootClamp: true}
	if err := state.apply(ctx, fw, booted, desired, nil, 0); err != nil || state.mode != "monitor" {
		t.Fatalf("enforced despite the boot clamp: %v %v", state.mode, err)
	}
	state.mode = "off"
	cfg := config{allow: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}}
	controls := []netip.Addr{netip.MustParseAddr("2001:db8::123")}
	if err := state.apply(ctx, fw, cfg, desired, controls, 0); err != nil || state.mode != "enforce" {
		t.Fatalf("did not switch to enforce: %v %v", state.mode, err)
	}
	full := scripts[len(scripts)-2]
	for _, pair := range [][2]string{{"ip saddr @allow4 return", "ip saddr @deny4 drop"}, {"ip6 daddr @allowout6 return", "ip6 daddr @denyout6 drop"}} {
		first, second := strings.Index(full, pair[0]), strings.Index(full, pair[1])
		if first < 0 || second <= first {
			t.Fatalf("allow must precede deny: %s", full)
		}
	}
	if !strings.Contains(full, "2001:db8::123/128") {
		t.Fatal("control-plane address has no outbound exemption")
	}
	before := len(scripts)
	if err := state.apply(ctx, fw, cfg, desired, controls, 0); err != nil || len(scripts) != before+1 || !strings.Contains(scripts[before], "flush set") {
		t.Fatal("unchanged policy rebuilt kernel meters")
	}
	if err := state.apply(ctx, fw, cfg, remotePolicy{Mode: "off"}, nil, 0); err != nil ||
		state.mode != "off" || commands[len(commands)-1] != "delete table inet ironline" {
		t.Fatalf("off did not remove the table: %v %v", state.mode, err)
	}
}
