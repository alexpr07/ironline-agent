package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWAFConstrainedLearnedSignatures(t *testing.T) {
	now := time.Now()
	peer := netip.MustParseAddr("8.8.4.4")
	h := &hunterState{ready: now.Add(-48 * time.Hour),
		baseline: map[hunterWebKey]time.Time{{IP: peer, Route: "/ordinary"}: now}}
	p := profile{mode: "enforce", wafMode: "enforce", wafUntil: now.Add(time.Minute), hunter: &hunterPolicy{
		BaselineVisitors: 1, Enforce: true, Signatures: []hunterSignature{
			{"route", "route", "fixture-marker"}, {"agent", "user_agent", "FixtureAgent"}, {"param", "parameter_name", "fixtureParam"},
		}, Conditions: map[string]hunterCondition{"route": {Method: "POST"}, "agent": {Method: "GET", Parameter: "exactName"}, "param": {Method: "DELETE"}},
	}}
	handler := wafHandlerWithClock(func() profile { return p }, nil, func() time.Time { return now }, h)
	for _, tc := range []struct {
		route, method, ua string
		want              int
	}{
		{"/fixture-marker", "POST", "", 403},
		{"/fixture-marker", "GET", "", 200},
		{"/fixture-marker", "", "", 200},
		{"/ordinary?exactName=1", "GET", "FixtureAgent", 403},
		{"/ordinary?other=exactName", "GET", "FixtureAgent", 200},
		{"/ordinary?prefix-exactName=1", "GET", "FixtureAgent", 200},
		{"/ordinary?exactName=1", "POST", "FixtureAgent", 200},
		{"/ordinary?exactName=1", "", "FixtureAgent", 200},
		{"/ordinary?fixtureParam=1", "DELETE", "", 403},
		{"/ordinary?fixtureParam=1", "PUT", "", 200},
	} {
		if got := runLearnedWAF(handler, tc.route, tc.method, tc.ua, "1.1.1.1"); got != tc.want {
			t.Fatalf("%s %s: status=%d, want %d", tc.method, tc.route, got, tc.want)
		}
		now = now.Add(time.Minute)
		p.wafUntil = now.Add(time.Minute)
	}
	delete(p.hunter.Conditions, "agent")
	if got := runLearnedWAF(handler, "/ordinary", "GET", "FixtureAgent", "1.1.1.1"); got != 200 {
		t.Fatalf("withheld UA became unconditional: %d", got)
	}
	p.hunter.Conditions = nil
	if got := runLearnedWAF(handler, "/ordinary", "", "FixtureAgent", "1.1.1.1"); got != 403 {
		t.Fatalf("legacy single-field policy did not match: %d", got)
	}
}

func runLearnedWAF(handler http.Handler, route, method, ua, peer string) int {
	req := httptest.NewRequest(http.MethodGet, "/check", nil)
	req.Header.Set("X-Original-URI", route)
	req.Header.Set("X-Original-Method", method)
	req.Header.Set("X-Real-IP", peer)
	req.Header.Set("User-Agent", ua)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	return response.Code
}

func TestWAFBehavioralEscalation(t *testing.T) {
	for _, scenario := range []string{"expiry", "window", "same signature", "refusal", "baseline overlap", "baseline saturation", "withdrawn",
		"condition changed", "mode changed", "exclusion", "allowlist", "expired policy", "lease gap", "learning", "enrollment"} {
		t.Run(scenario, func(t *testing.T) {
			now := time.Now()
			baseline := hunterWebKey{IP: netip.MustParseAddr("8.8.4.4"), Route: "/ordinary"}
			h := &hunterState{ready: now.Add(-48 * time.Hour), baseline: map[hunterWebKey]time.Time{baseline: now}, enrollment: "first"}
			p := profile{mode: "enforce", wafMode: "enforce", wafUntil: now.Add(25 * time.Second), hunterEpoch: 1,
				hunter: &hunterPolicy{BaselineVisitors: 1, LearningSeconds: 86400, Enforce: true,
					Signatures: []hunterSignature{{"first", "route", "fixture-first"}, {"second", "route", "fixture-second"}},
					Conditions: map[string]hunterCondition{"first": {Method: "GET"}, "second": {Method: "GET"}}}}
			events := make(chan sighting, 2)
			handler := wafHandlerWithClock(func() profile { return p }, events, func() time.Time { return now }, h)
			update := func(next profile) {
				next.hunterEpoch = hunterPolicyEpoch(p, next, now)
				p = next
			}
			advance := func(seconds int) {
				for range seconds {
					now = now.Add(time.Second)
					next := p
					next.wafUntil = now.Add(25 * time.Second)
					update(next)
				}
			}
			request := func(route, peer string, want int) {
				t.Helper()
				if got := runLearnedWAF(handler, route, "GET", "", peer); got != want {
					t.Fatalf("%s from %s: status=%d, want %d", route, peer, got, want)
				}
			}
			const peer = "1.1.1.1"
			request("/fixture-first", peer, 403)
			advance(1)
			request("/fixture-first", peer, 403)
			request("/ordinary", peer, 200)
			if scenario == "window" {
				advance(59)
			}
			second := "/fixture-second"
			if scenario == "same signature" {
				second = "/fixture-first"
			}
			request(second, peer, 403)
			if scenario == "same signature" || scenario == "window" {
				request("/ordinary", peer, 200)
				return
			}
			request("/ordinary", peer, 403)
			request("/ordinary", "9.9.9.9", 200)
			if len(events) != 0 {
				t.Fatal("behavioral deny generated a firewall job")
			}
			request("/.env", peer, 403)
			select {
			case row := <-events:
				if row.event.Kind != "waf-attack" || !row.event.Blocked {
					t.Fatalf("unexpected deterministic telemetry: %+v", row)
				}
			default:
				t.Fatal("temporary deny hid deterministic WAF telemetry")
			}
			next := p
			switch scenario {
			case "expiry":
				advance(899)
				request("/ordinary", peer, 403)
				advance(1)
			case "refusal":
				h.feedback[hunterFeedback{ID: "second", Refused: true}] = now
			case "baseline overlap":
				h.baseline[hunterWebKey{IP: baseline.IP, Route: "/fixture-second"}] = now
			case "baseline saturation":
				h.saturated = now
			case "withdrawn", "condition changed":
				policy := *p.hunter
				if scenario == "withdrawn" {
					policy.Signatures = policy.Signatures[:1]
				} else {
					policy.Conditions = map[string]hunterCondition{"first": {Method: "GET"}, "second": {Method: "POST"}}
				}
				next.hunter = &policy
				update(next)
			case "mode changed":
				next.mode = "monitor"
				update(next)
				next.mode = "enforce"
				update(next)
			case "exclusion":
				next.wafExclusions = []string{"/ordinary"}
				update(next)
			case "allowlist":
				next.rules = []networkRule{{netip.MustParsePrefix(peer + "/32"), "allow", "in"}}
				update(next)
			case "expired policy", "lease gap":
				now = p.wafUntil
				if scenario == "lease gap" {
					next.wafUntil = now.Add(25 * time.Second)
					update(next)
				}
			case "learning":
				h.ready = now
			case "enrollment":
				h.bindEnrollment("replacement")
				if len(h.behavior) != 0 {
					t.Fatal("enrollment retained peer state")
				}
			}
			request("/ordinary", peer, 200)
		})
	}
}

func TestWAFBehaviorPeerBound(t *testing.T) {
	now := time.Now()
	h := &hunterState{}
	for i := range 513 {
		h.recordDenial(netip.AddrFrom4([4]byte{8, 0, byte(i / 256), byte(i % 256)}), "fixture", now)
	}
	if len(h.behavior) != 512 {
		t.Fatalf("tracking %d peers, want 512", len(h.behavior))
	}
	h.recordDenial(netip.MustParseAddr("8.8.8.8"), "fixture", now.Add(time.Minute))
	if len(h.behavior) != 1 {
		t.Fatalf("expired peers were not pruned: %d", len(h.behavior))
	}
}

type conditionTransport func(*http.Request) (*http.Response, error)

func (f conditionTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestLearnedConditionsPolicyValidation(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, fields string
		valid        bool
	}{
		{"legacy", "", true},
		{"valid", fmt.Sprintf(`,"conditions":{"%s":{"method":"PATCH","parameter":"only_this"}}`, id), true},
		{"unknown ID", `,"conditions":{"unbound":{"method":"GET"}}`, false},
		{"bad method", fmt.Sprintf(`,"conditions":{"%s":{"method":"get"}}`, id), false},
		{"bad parameter", fmt.Sprintf(`,"conditions":{"%s":{"method":"GET","parameter":"name.value"}}`, id), false},
		{"missing method", fmt.Sprintf(`,"conditions":{"%s":{"parameter":"only_this"}}`, id), false},
		{"unknown key", fmt.Sprintf(`,"conditions":{"%s":{"method":"GET","extra":1}}`, id), false},
		{"null parameter", fmt.Sprintf(`,"conditions":{"%s":{"method":"GET","parameter":null}}`, id), false},
		{"too many", fmt.Sprintf(`,"conditions":{"%s":{"method":"GET"},"extra":{"method":"GET"}}`, id), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := client{base: "https://fixture.example", http: &http.Client{Transport: conditionTransport(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("X-IronLine-Shared-AI") != "1" {
					t.Fatal("agent did not advertise shared AI support")
				}
				body := fmt.Sprintf(`{"entitled":true,"desired_mode":"enforce","indicators":[],"hunter":{
				"digest_seconds":120,"learning_seconds":86400,"max_items":32,"max_bytes":16384,"baseline_visitors":3,
				"signatures":[{"id":"%s","field":"user_agent","literal":"FixtureAgent"}]%s}}`, id, tc.fields)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}}
			policy, err := c.policy(context.Background())
			if (err == nil) != tc.valid {
				t.Fatalf("validation: %v, want valid=%v", err, tc.valid)
			}
			if tc.name == "valid" && policy.Hunter.Conditions[id] != (hunterCondition{Method: "PATCH", Parameter: "only_this"}) {
				t.Fatal("validated condition was not preserved")
			}
		})
	}
}

func TestLearningSuppressesOnlyAIInbound(t *testing.T) {
	policy := remotePolicy{HunterOnly: []string{"8.8.4.4", "1.1.1.1"}, HunterBlocked: []string{"8.8.4.4", "1.1.1.1", "9.9.9.9"},
		Indicators: []indicator{
			{IP: "8.8.4.4", Source: "shared", Direction: "in"}, {IP: "1.1.1.1", Source: "account", Direction: "in"},
			{IP: "1.1.1.1", Source: "account", Direction: "out"}, {IP: "9.9.9.9", Source: "shared", Direction: "in"},
		}}
	want := append([]indicator(nil), policy.Indicators[2:]...)
	suppressLearningIPs(&policy)
	if !reflect.DeepEqual(policy.Indicators, want) || !reflect.DeepEqual(policy.HunterBlocked, []string{"9.9.9.9"}) {
		t.Fatalf("incorrect learning policy: %+v", policy)
	}
}
