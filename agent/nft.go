package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

var sets = []string{"in4", "in6", "out4", "out6"}

type nft struct {
	run func(context.Context, string, ...string) error
}

func newNFT() nft {
	return nft{func(ctx context.Context, script string, args ...string) error {
		call, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(call, "nft", args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		cmd.Stdin = strings.NewReader(script)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return nil
	}}
}

const table = `table inet ironline {
  set in4 { type ipv4_addr; flags timeout; size 256; }
  set in6 { type ipv6_addr; flags timeout; size 256; }
  set out4 { type ipv4_addr; flags timeout; size 256; }
  set out6 { type ipv6_addr; flags timeout; size 256; }
%s
  chain inbound {
    type filter hook input priority filter - 5; policy accept;
%s    ct state new meta l4proto { tcp, udp } limit rate 200/second burst 200 packets log prefix "ironline:v1:in "
%s  }
  chain outbound {
    type filter hook output priority -5; policy accept;
%s    ct state new meta l4proto { tcp, udp } limit rate 200/second burst 200 packets log prefix "ironline:v1:out "
  }
  chain forwarded {
    type filter hook forward priority -5; policy accept;
    ct direction original ct status dnat jump published
  }
  chain published {
%s    ct state new meta l4proto { tcp, udp } limit rate 200/second burst 200 packets log prefix "ironline:v1:in "
  }
}
`

func subnetRules(policy remotePolicy, allow []netip.Prefix, controls []netip.Addr) []networkRule {
	var rules []networkRule
	for _, prefix := range policy.SharedSubnets {
		if cdnIP(prefix.Addr()) ||
			slices.ContainsFunc(allow, prefix.Overlaps) ||
			slices.ContainsFunc(controls, func(ip netip.Addr) bool { return prefix.Contains(ip.Unmap()) }) ||
			slices.ContainsFunc(policy.Rules, func(rule networkRule) bool {
				return rule.Action == "allow" && prefix.Overlaps(rule.Prefix)
			}) {
			continue
		}
		rules = append(rules, networkRule{prefix, "deny", "in"})
	}
	return rules
}

func inventorySet(name string, ranges []portRange) string {
	def := fmt.Sprintf("  set %s { type inet_service; flags interval; auto-merge; ", name)
	if len(ranges) > 0 {
		def += fmt.Sprintf("elements = { %s }; ", inventoryElements(ranges))
	}
	return def + "}\n"
}

// inventoryChain renders the inventory chain, its sets and the jump into it.
// Loopback is exempt inside the chain so the jump position in the caller does not matter.
// The chain logs non-inventory new connections at a rate limit in every mode (monitor: would-drop
// visibility); the drop verdict requires both the agent and the inventory in enforce mode.
func inventoryChain(inv *inventoryPolicy, enforce bool, allowin4, allowin6 bool) (sets, jump, chain string) {
	if inv == nil {
		return "", "", ""
	}
	sets = inventorySet("inv_tcp", inv.TCP) + inventorySet("inv_udp", inv.UDP)
	var body strings.Builder
	body.WriteString("    iifname \"lo\" return\n")
	if inv.BypassAllow && enforce {
		// The allow sets only exist when matching entries render — referencing a missing set fails the load.
		if allowin4 {
			body.WriteString("    ip saddr @allow4 return\n")
		}
		if allowin6 {
			body.WriteString("    ip6 saddr @allow6 return\n")
		}
	}
	body.WriteString("    tcp dport @inv_tcp return\n    udp dport @inv_udp return\n")
	body.WriteString("    limit rate 60/minute burst 10 packets log prefix \"ironline:v1:invdrop \"\n")
	// Lockout guard: an empty TCP inventory never drops — a worker mistake must not take ssh down.
	if enforce && inv.Mode == "enforce" && len(inv.TCP) > 0 {
		body.WriteString("    drop\n")
	}
	chain = fmt.Sprintf("  chain inventory_in {\n%s  }\n", body.String())
	jump = "    ct state new meta l4proto { tcp, udp } jump inventory_in\n"
	return sets, jump, chain
}

func ruleset(enforce bool, allow []netip.Prefix, inv *inventoryPolicy, custom ...networkRule) string {
	if !enforce {
		sets, jump, chain := inventoryChain(inv, false, false, false)
		return fmt.Sprintf(table, sets+chain, jump, "", "", "")
	}
	var extra, inbound, outbound strings.Builder
	inbound.WriteString("    meta l4proto tcp ct state invalid drop\n    iifname \"lo\" return\n")
	outbound.WriteString("    oifname \"lo\" return\n")
	entries := append([]networkRule(nil), custom...)
	for _, prefix := range allow {
		entries = append(entries, networkRule{prefix, "allow", "both"})
	}
	for _, family := range []int{4, 6} {
		fmt.Fprintf(&extra, "  set flood%d { type ipv%d_addr . inet_service; flags dynamic,timeout; timeout 30s; size 16384; }\n", family, family)
	}
	for _, action := range []string{"allow", "deny"} {
		verdict := "return"
		if action == "deny" {
			verdict = "drop"
		}
		for _, dir := range []string{"in", "out"} {
			target, suffix, field := &inbound, "", "saddr"
			if dir == "out" {
				target, suffix, field = &outbound, "out", "daddr"
			}
			for _, family := range []int{4, 6} {
				var prefixes []string
				for _, item := range entries {
					if item.Action == action && (item.Direction == "both" || item.Direction == dir) &&
						item.Prefix.Addr().Is4() == (family == 4) {
						prefixes = append(prefixes, item.Prefix.String())
					}
				}
				if len(prefixes) == 0 {
					continue
				}
				name, protocol := fmt.Sprintf("%s%s%d", action, suffix, family), "ip"
				if family == 6 {
					protocol = "ip6"
				}
				fmt.Fprintf(&extra, "  set %s { type ipv%d_addr; flags interval; auto-merge; elements = { %s }; }\n",
					name, family, strings.Join(prefixes, ", "))
				fmt.Fprintf(target, "    %s %s @%s %s\n", protocol, field, name, verdict)
			}
		}
	}
	extra.WriteString(`  chain inbound_meter {
    update @flood4 { ip saddr . tcp dport limit rate over 50/second burst 100 packets } counter drop
    update @flood6 { ip6 saddr . tcp dport limit rate over 50/second burst 100 packets } counter drop
  }`)
	inbound.WriteString("    ip saddr @in4 drop\n    ip6 saddr @in6 drop\n")
	outbound.WriteString("    ip daddr @out4 drop\n    ip6 daddr @out6 drop\n")
	allowin := func(family4 bool) bool {
		return slices.ContainsFunc(entries, func(item networkRule) bool {
			return item.Action == "allow" && (item.Direction == "both" || item.Direction == "in") &&
				item.Prefix.Addr().Is4() == family4
		})
	}
	invSets, invJump, invChain := inventoryChain(inv, true, allowin(true), allowin(false))
	// The jump goes first: inventory governs allowlisted peers by default (bypass is explicit opt-in
	// inside the chain). Forwarded/DNAT traffic in the published chain is out of scope.
	inboundFinal := invJump + inbound.String()
	return fmt.Sprintf(table, invSets+invChain+extra.String(), inboundFinal,
		"    ct state new tcp dport { 22, 80, 443 } tcp flags & (syn | ack) == syn jump inbound_meter\n", outbound.String(), inbound.String())
}

func (n nft) exists(ctx context.Context) (bool, error) {
	err := n.run(ctx, "", "list", "table", "inet", "ironline")
	if err == nil {
		return true, nil
	}
	if strings.Contains(err.Error(), "No such file or directory") {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return false, nil
		}
	}
	return false, err
}

func (n nft) setup(ctx context.Context, cfg config, inv *inventoryPolicy, custom ...networkRule) error {
	exists, err := n.exists(ctx)
	if err != nil {
		return err
	}
	script := ruleset(cfg.enforce, cfg.allow, inv, custom...)
	if exists {
		script = "delete table inet ironline\n" + script
	}
	return n.run(ctx, script, "-f", "-")
}

func (n nft) cleanup(ctx context.Context) error {
	exists, err := n.exists(ctx)
	if err != nil || !exists {
		return err
	}
	return n.run(ctx, "", "delete", "table", "inet", "ironline")
}

func (n nft) replace(ctx context.Context, indicators []block) error {
	var script strings.Builder
	for _, name := range sets {
		fmt.Fprintf(&script, "flush set inet ironline %s\n", name)
	}
	for _, row := range indicators {
		script.WriteString(addElement(row))
	}
	return n.run(ctx, script.String(), "-f", "-")
}

func addElement(row block) string {
	if cdnIP(row.IP) {
		return ""
	}
	family := 6
	if row.IP.Is4() {
		family = 4
	}
	return fmt.Sprintf("add element inet ironline %s%d { %s timeout %ds }\n", row.Direction, family, row.IP, row.TTL)
}

func (n nft) addLocal(ctx context.Context, row block) error {
	return n.run(ctx, addElement(row), "-f", "-")
}
