package main

import (
	"context"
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
		if got := inspectWAF(item.uri, nil, item.body); got != item.kind {
			t.Errorf("classification = %q, want %q", got, item.kind)
		}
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
