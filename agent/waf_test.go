package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestWAFClassifier(t *testing.T) {
	for _, item := range []struct{ uri, body, kind string }{
		{"/search?q=union%20select", "", "sql"},
		{"/search?q=red%20onions", "", ""},
		{"/", "select plan from list", ""},
		{"/api", `q=` + "x%3B" + "whoami", "command"},
		{"/%252e%252e/config", "", "traversal"},
		{"/.git/config", "", "traversal"},
		{"/comments", "tag=" + "%3Cscript%3E", "xss"},
		{"/preview?host=169.254.169.254", "", "ssrf"},
	} {
		if got, _ := inspectWAF(item.uri, nil, item.body); got != item.kind {
			t.Errorf("classification = %q, want %q", got, item.kind)
		}
	}
}

func TestWAFEvidenceWithAccessLogContext(t *testing.T) {
	now := time.Now()
	p := profile{mode: "enforce", wafMode: "monitor", wafUntil: now.Add(time.Minute)}
	events := make(chan sighting, 1)
	handler := wafHandler(func() profile { return p }, events)
	const base = "/api/private-folder"
	const uri = base + "?secret=secret-query-value"
	for _, tc := range []struct{ uri, body, ua, surface string }{
		{uri, "q=union%20select&password=secret-form-value", "", "body"},
		{base + "?q=union%20select&secret=secret-query-value", "", "", "query"},
		{base + "/.env", "", "", "path"},
		{uri, "", "php://secret-header-value", "header"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/check", strings.NewReader(tc.body))
		r.Header.Set("X-Original-URI", tc.uri)
		r.Header.Set("X-Original-Method", "POST")
		r.Header.Set("X-Real-IP", "8.8.4.4")
		r.Header.Set("User-Agent", tc.ua)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		select {
		case hit := <-events:
			evidence := hit.event.WAF
			if w.Code != 200 || evidence == nil || evidence.CheckStatus != 200 || evidence.Surface != tc.surface ||
				evidence.Method != "POST" || !strings.HasPrefix(evidence.Path, "/api/[redacted]") ||
				(evidence.BodyType == "form") != (tc.surface == "body") {
				t.Fatalf("unexpected finding for %s: %+v", tc.surface, evidence)
			}
			published, err := json.Marshal(hit.event)
			if err != nil || strings.Contains(string(published), "secret") || strings.Contains(string(published), "private-folder") {
				t.Fatal("raw request details in telemetry")
			}
		default:
			t.Fatalf("no WAF finding for %s", tc.surface)
		}
	}

	l := &wafLog{}
	ip := netip.MustParseAddr("8.8.4.4")
	hit := newWAFEvidence(uri, "body", "POST", now, 200)
	add := func(ip, method, target, status string, when time.Time) {
		l.add(fmt.Sprintf(`%s - - [%s] "%s %s HTTP/1.1" %s 100`, ip, when.Format("02/Jan/2006:15:04:05 -0700"), method, target, status))
	}
	add(ip.String(), "POST", base+"?q=previous", "404", now.Add(-5*time.Second))
	add(ip.String(), "POST", uri, "201", now)
	add(ip.String(), "POST", base+"?q=next", "403", now.Add(6*time.Second))
	add(ip.String(), "GET", uri, "500", now)
	add("9.9.9.9", "POST", uri, "500", now)
	add(ip.String(), "POST", uri, "404", now.Add(-16*time.Second))
	match := l.correlate(ip, *hit)
	if match == nil || match.Status == nil || *match.Status != 201 || match.Before != 1 || match.After != 1 {
		t.Fatalf("unexpected access-log correlation: %+v", match)
	}
	add(ip.String(), "POST", uri, "202", now)
	if match := l.correlate(ip, *hit); match == nil || match.Status != nil {
		t.Fatalf("ambiguous requests must not get a response status: %+v", match)
	}
	if match := l.correlate(ip, *newWAFEvidence("/missing", "path", "POST", now, 200)); match != nil {
		t.Fatalf("unrelated log entries became evidence: %+v", match)
	}
}

func TestWAFProbeBurstAndApacheEvidence(t *testing.T) {
	now := time.Now()
	paths := []string{"/.env.production", "/.env.local", "/.env.backup", "/backup/.git/config",
		"/.aws/credentials", "/docker-compose.yml", "/config/secrets.yml"}
	ip := netip.MustParseAddr("8.8.4.4")
	budget := 24
	var events []defenseEvent
	for _, path := range paths {
		signal, surface := inspectWAF(path, nil, "")
		hit := newWAFEvidence(path, surface, "GET", now, 200)
		_, hit.Match = describeWAF(path, "", nil, surface, signal, "")
		if signal != "traversal" || hit.Path != path || hit.Match == "" {
			t.Fatalf("probe details missing for %q: %+v", path, hit)
		}
		events = collectWAF(events, defenseEvent{IP: ip, Kind: "waf-attack", Signal: signal, Count: 1, WAF: hit}, &budget)
	}
	if len(events) != 1 || events[0].Count != len(paths) || len(events[0].WAFMore) != len(paths)-1 || budget != 24-len(paths) {
		t.Fatalf("burst lost distinct requests: %+v", events)
	}
	for _, tc := range []struct{ uri, body, surface, signal, format, name, match string }{
		{"/search?q=1'%20UNION%20SELECT%20username,password%20FROM%20users--&token=ordinary-secret", "", "query", "sql", "", "q", "UNION SELECT"},
		{"/form", "comment=%3Cscript%3E&password=ordinary-secret", "body", "xss", "form", "comment", "<script>"},
		{"/api", `{"note":"<script>","token":"ordinary-secret"}`, "body", "xss", "json", "note", "<script>"},
	} {
		name, match := describeWAF(tc.uri, tc.body, nil, tc.surface, tc.signal, tc.format)
		if name != tc.name || match != tc.match {
			t.Fatalf("incorrect WAF excerpt %q=%q", name, match)
		}
	}
	if site := wafSite("www.epowi.com:443"); site != "www.epowi.com" {
		t.Fatalf("lost site name: %q", site)
	}
	const prefixed = `www.epowi.com:443 162.158.63.191 - - [28/Dec/2026:15:08:51 -0500] "GET /.git/config HTTP/1.1" 404 5915 "-" "Mozilla/5.0 ..."`
	const plain = `172.71.183.63 - - [28/Dec/2026:15:08:47 -0500] "GET /.env.production HTTP/1.1" 404 521 "-" "Mozilla/5.0 ..."`
	logs := &wafLog{}
	logs.add(prefixed)
	logs.add(plain)
	if logs.rows[0].site != "www.epowi.com" || logs.rows[0].ip.String() != "162.158.63.191" || logs.rows[1].ip.String() != "172.71.183.63" {
		t.Fatalf("Apache formats parsed incorrectly: %+v %+v", logs.rows[0], logs.rows[1])
	}
	edgeHit := newWAFEvidence("/.git/config", "path", "GET", logs.rows[0].at, 200)
	edgeHit.Site = "www.epowi.com"
	if got := logs.correlate(ip, *edgeHit); got != nil {
		t.Fatal("unrelated CDN edge was correlated with a visitor")
	}
	hit := newWAFEvidence("/.git/config", "path", "GET", now, 429)
	hit.Site, hit.EventID = "www.epowi.com", "B7SA3WG3WDFMCCI5THVS35D465"
	pending := map[string]wafPendingEvent{hit.EventID: {now.Unix(), ip}}
	if got := logs.late(pending, now); len(got) != 0 {
		t.Fatal("status was available before the access log arrived")
	}
	logs.add(hit.EventID + " 404")
	if got := logs.late(pending, now); len(got) != 1 || got[0].Status != 404 {
		t.Fatalf("late status lost: %+v", got)
	}
	if got := logs.correlate(ip, *hit); got == nil || !got.Linked || got.Status == nil || *got.Status != 404 {
		t.Fatalf("final status was not recovered via event ID: %+v", got)
	}
	logged := newWAFEvidence("/.env.production", "path", "GET", logs.rows[1].at, 200)
	if got := logs.correlate(logs.rows[1].ip, *logged); got == nil || got.Linked || got.Status == nil || *got.Status != 404 {
		t.Fatalf("legacy same-address log correlation failed: %+v", got)
	}
}

func TestWAFFirstRequestAndLease(t *testing.T) {
	current := profile{mode: "enforce", wafMode: "monitor", wafUntil: time.Now().Add(time.Minute)}
	events := make(chan sighting, 10)
	handler := wafHandler(func() profile { return current }, events)
	check := func(uri, ip, body string) int {
		r := httptest.NewRequest(http.MethodPost, "/check", strings.NewReader(body))
		r.Header.Set("X-Original-URI", uri)
		r.Header.Set("X-Real-IP", ip)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if got := check("/.env", "8.8.8.8", ""); got != 200 {
		t.Fatalf("Monitor returned %d", got)
	}
	if hit := <-events; hit.fast || hit.event.Blocked || hit.event.Signal != "traversal" {
		t.Fatal("Monitor generated a block event")
	}
	current.wafMode = "enforce"
	if got := check("/.env", "8.8.8.8", ""); got != 403 {
		t.Fatalf("first Enforce request returned %d", got)
	}
	hit := <-events
	if !hit.fast || !hit.event.Blocked {
		t.Fatal("Enforce did not request the local path")
	}
	cfg := config{allow: []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")}}
	guard := newGuard(cfg)
	fw := nft{func(context.Context, string, ...string) error { return nil }}
	now := time.Now()
	if err := guard.sync(context.Background(), fw, cfg, remotePolicy{Mode: "enforce", WAFMode: "enforce"}, nil, now); err != nil ||
		!guard.fastBlock(context.Background(), fw, fastJob{hit.event, now}) {
		t.Fatal("WAF finding did not reach the existing fast path")
	}
	current.wafExclusions = []string{"/cms/editor"}
	current.local = cfg.allow
	if check("/cms/editor/preview", "8.8.8.8", "q=union%20select") != 200 ||
		check("/.env", "127.0.0.1", "") != 200 || check("/.env", "9.9.9.9", "") != 200 ||
		check("/news", "8.8.8.8", strings.Repeat("x", maxWAFBody)+"%3Cscript%3E") != 200 || len(events) != 0 {
		t.Fatal("exclusion, allowlist, loopback, or body bound ignored")
	}
	if check("/cms/editorial", "8.8.8.8", "q=union%20select") != 403 || len(events) != 1 {
		t.Fatal("exclusion must match a path segment")
	}
	current.wafUntil = time.Now().Add(-time.Second)
	if check("/.env", "8.8.8.8", "") != 200 || len(events) != 1 {
		t.Fatal("expired WAF did not fail open")
	}
	for _, address := range []string{"0.0.0.0:9099", "localhost:9099", "/tmp/waf.sock", "/run/ironline/../waf.sock", "[::]:9099"} {
		if validWAFListen(address) {
			t.Fatalf("accepted unsafe local address %q", address)
		}
	}
	if !validWAFListen("/run/ironline/waf.sock") || !validWAFListen("127.0.0.1:9099") {
		t.Fatal("default local addresses rejected")
	}
}

func BenchmarkWAFInspection(b *testing.B) {
	data := strings.Repeat("name=ordinary+form+input&", 600)
	b.ReportAllocs()
	for b.Loop() {
		inspectWAF("/form?source=website", []string{"POST", "Chrome", "example.test"}, data)
	}
}

func TestWAFAppliesDeniesToVisitorsBehindCDN(t *testing.T) {
	policy := remotePolicy{WAFMode: "enforce", HunterBlocked: []string{"8.8.8.8", "8.8.4.4"},
		SharedSubnets: []netip.Prefix{netip.MustParsePrefix("45.155.205.0/24")},
		Rules: []networkRule{{netip.MustParsePrefix("9.9.9.9/32"), "deny", "in"}, {netip.MustParsePrefix("1.0.0.1/32"), "deny", "out"},
			{netip.MustParsePrefix("8.8.4.4/32"), "allow", "both"}}}
	for _, test := range []struct {
		firewall, waf, ip string
		want              int
	}{
		{"enforce", "enforce", "8.8.8.8", 403}, {"enforce", "enforce", "9.9.9.9", 403}, {"enforce", "enforce", "45.155.205.7", 403},
		{"enforce", "enforce", "8.8.4.4", 200}, {"enforce", "enforce", "1.0.0.1", 200}, {"enforce", "enforce", "4.2.2.2", 200},
		{"monitor", "enforce", "8.8.8.8", 200}, {"enforce", "monitor", "8.8.8.8", 200},
	} {
		policy.WAFMode = test.waf
		p := policyProfile(test.firewall, config{}, policy, nil, time.Now().Add(time.Minute))
		r := httptest.NewRequest("GET", "/check", nil)
		r.Header.Set("X-Real-IP", test.ip)
		r.Header.Set("X-Original-URI", "/")
		w := httptest.NewRecorder()
		wafHandler(func() profile { return p }, make(chan sighting, 1)).ServeHTTP(w, r)
		if w.Code != test.want {
			t.Errorf("%+v: got %d", test, w.Code)
		}
	}
}
