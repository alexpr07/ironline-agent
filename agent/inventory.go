package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

type portRange struct{ start, end uint16 }

type inventoryPolicy struct {
	Mode        string
	BypassAllow bool
	TCP, UDP    []portRange
}

func parsePortRanges(raw []json.RawMessage) ([]portRange, error) {
	if len(raw) > 512 {
		return nil, errors.New("too many inventory ports")
	}
	var out []portRange
	for _, item := range raw {
		var single uint16
		if err := json.Unmarshal(item, &single); err == nil {
			if single == 0 {
				return nil, errors.New("invalid inventory port")
			}
			out = append(out, portRange{single, single})
			continue
		}
		var pair [2]uint16
		if err := json.Unmarshal(item, &pair); err != nil || pair[0] == 0 || pair[0] > pair[1] {
			return nil, errors.New("invalid inventory port range")
		}
		out = append(out, portRange{pair[0], pair[1]})
	}
	slices.SortFunc(out, func(a, b portRange) int { return int(a.start) - int(b.start) })
	return slices.Compact(out), nil
}

func inventoryElements(ports []portRange) string {
	var out string
	for i, p := range ports {
		if i > 0 {
			out += ", "
		}
		out += fmt.Sprintf("%d", p.start)
		if p.end != p.start {
			out += fmt.Sprintf("-%d", p.end)
		}
	}
	return out
}

// inventoryKey canonicalizes the policy for rebuild detection — any change in mode,
// bypass or the port sets must re-render the ruleset.
func inventoryKey(inv *inventoryPolicy) string {
	if inv == nil {
		return ""
	}
	return fmt.Sprintf("%s:%t:%s:%s", inv.Mode, inv.BypassAllow, inventoryElements(inv.TCP), inventoryElements(inv.UDP))
}

// withDecoys returns a copy of the policy with the decoy ports unioned into TCP —
// the honeypot listeners must stay reachable or they stop producing telemetry.
func withDecoys(inv *inventoryPolicy, ports []uint16) *inventoryPolicy {
	if inv == nil {
		return nil
	}
	out := *inv
	out.TCP = append([]portRange(nil), inv.TCP...)
	for _, port := range ports {
		out.TCP = append(out.TCP, portRange{port, port})
	}
	slices.SortFunc(out.TCP, func(a, b portRange) int { return int(a.start) - int(b.start) })
	out.TCP = slices.Compact(out.TCP)
	return &out
}
