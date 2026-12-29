package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHunterDigestMinimizesAndCorrelates(t *testing.T) {
	h := &hunterState{}
	p := profile{mode: "monitor", role: "web", hunter: &hunterPolicy{DigestSeconds: 120, LearningSeconds: 86400, MaxItems: 40, MaxBytes: 12288}}
	h.log(webLog, `app.example:443 8.8.8.8 - - [28/Dec/2026:15:08:51 -0500] "GET /shop/1234?cart=private-value HTTP/1.1" 500 20 "-" "Fixture/1.0"`, p)
	h.log(webLog, `app.example:443 8.8.8.8 - - [28/Dec/2026:15:08:51 -0500] "GET /.env.production HTTP/1.1" 404 20 "-" "Fixture/1.0"`, p)
	h.log(authLog, `sshd[123]: Accepted publickey for sensitive_username from 8.8.8.8 port 9876 ssh2`, p)
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(h.investigation(p, time.Now()), &envelope); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(envelope["actor_ips"]), "8.8.8.8") {
		t.Fatal("missing private control-plane attribution")
	}
	delete(envelope, "actor_ips")
	raw, _ := json.Marshal(envelope)
	digest := string(raw)
	for _, text := range []string{"/shop/{id}", "cart", `"actor":"a1"`, `"actors":["a1"]`, `"learning":true`, "app.example", "Fixture/1.0", "publickey"} {
		if !strings.Contains(digest, text) {
			t.Errorf("missing %q: %s", text, digest)
		}
	}
	for _, text := range []string{"8.8.8.8", "private-value", "sensitive_username", ".env.production"} {
		if strings.Contains(digest, text) {
			t.Errorf("unexpected %q", text)
		}
	}
	if h.investigation(p, time.Now()) != nil {
		t.Fatal("duplicate investigation interval")
	}
}

func TestHunterCloudflareWebStatus(t *testing.T) {
	h := &hunterState{}
	p := profile{mode: "monitor", role: "web", wafMode: "monitor", wafUntil: time.Now().Add(time.Minute),
		local: []netip.Prefix{netip.MustParsePrefix("162.158.0.0/15")}, hunter: &hunterPolicy{DigestSeconds: 120, MaxItems: 40, MaxBytes: 12288}}
	h.log(webLog, `www.epowi.com:443 162.158.63.191 - - [28/Dec/2026:15:08:51 -0500] "GET /manager/html HTTP/1.1" 404 5915 "-" "Fixture/1.0"`, p)
	req := httptest.NewRequest("GET", "/check", nil)
	req.Header.Set("X-Real-IP", "8.8.4.4")
	req.Header.Set("X-Original-URI", "/manager/html")
	req.Header.Set("X-Original-Method", "GET")
	req.Header.Set("X-Original-Host", "www.epowi.com:443")
	res := httptest.NewRecorder()
	handler := wafHandler(func() profile { return p }, nil, h)
	handler.ServeHTTP(res, req)
	id := res.Header().Get("X-IronLine-Event")
	if !h.linkWeb(id+" 404", time.Now()) || h.rows[0].ip.String() != "8.8.4.4" || h.rows[0].item["status"] != 404 {
		t.Fatal("ordinary WAF check did not link the real visitor to the final response")
	}
	p.hunterBlocked = map[netip.Addr]bool{netip.MustParseAddr("8.8.4.4"): true}
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != 200 {
		t.Fatal("Monitor blocked a visitor")
	}
	p.mode = "enforce"
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != 200 {
		t.Fatal("WAF Monitor blocked a visitor")
	}
	p.wafMode = "enforce"
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != 403 {
		t.Fatal("Enforce did not apply the leased real-visitor decision")
	}
}

func TestHunterRestartAndOrdinaryTraffic(t *testing.T) {
	h := &hunterState{}
	now := time.Now()
	ip := netip.MustParseAddr("8.8.8.8")
	web := func(route string, status int) hunterItem {
		return hunterItem{"type": "web", "site": "shop.example", "route": route, "status": status,
			"method": "GET", "params": []string{}, "user_agent": "fixture"}
	}
	h.add(web("/monday/probe", 404), ip, now.Add(-72*time.Hour))
	h.loginSeen(ip, "admin", now.Add(-72*time.Hour))
	for range 10000 {
		h.add(web("/products/{id}", 200), ip, now.Add(-time.Hour))
	}
	path := filepath.Join(t.TempDir(), "hunter.json")
	h.save(path, now)
	restored := &hunterState{}
	restored.load(path, now)
	if seen, network := restored.loginSeen(ip, "admin", now); !seen || !network {
		t.Fatal("normal login looked new after restarting")
	}
	if seen, network := restored.loginSeen(netip.MustParseAddr("8.8.8.9"), "admin", now); seen || !network {
		t.Fatal("familiar network and new IP not distinguished")
	}
	restored.add(web("/thursday/probe", 401), ip, now)
	p := profile{mode: "monitor", role: "web", hunter: &hunterPolicy{DigestSeconds: 120, LearningSeconds: 86400, MaxItems: 40, MaxBytes: 12288}}
	result := string(restored.investigation(p, now))
	for _, expected := range []string{"/monday/probe", "/thursday/probe", `"history_days":3`, `"routine_routes_hit":1`, `"learning":false`} {
		if !strings.Contains(result, expected) {
			t.Errorf("threw away history: missing %s from %s", expected, result)
		}
	}
	if len(restored.baseline) != 1 {
		t.Fatalf("successful-traffic baseline was not compacted or restored: %d", len(restored.baseline))
	}
}

func TestHunterFindsChangedScriptPast3000Files(t *testing.T) {
	root := t.TempDir()
	for i := range 3300 {
		testWebFile(t, root, fmt.Sprintf("site/page%05d.php", i), "<?php echo 1;")
	}
	h := &hunterState{}
	initial := scanHunterFiles(context.Background(), []string{root}, h, nil, time.Now())
	if len(initial) != 3300 {
		t.Fatalf("baseline only scanned %d of 3300 scripts", len(initial))
	}
	testWebFile(t, root, "site/last/received.php", "<?php echo 2;")
	scanHunterFiles(context.Background(), []string{root}, h, initial, time.Now())
	if report := h.rows[0].item; report["path"] != "site/last/received.php" || report["change"] != "created" {
		t.Fatalf("did not pick up new script: %+v", report)
	}
}

func TestHunterLearnedSignatureGuard(t *testing.T) {
	now := time.Now()
	h := &hunterState{}
	sig := hunterSignature{ID: strings.Repeat("a", 64), Field: "route", Literal: "${known-marker}"}
	p := profile{mode: "enforce", wafMode: "enforce", hunter: &hunterPolicy{
		DigestSeconds: 120, BaselineVisitors: 3, Signatures: []hunterSignature{sig}}}
	ip := netip.MustParseAddr("8.8.8.8")
	if h.learned(p, "/${known-marker}", "", ip, now) {
		t.Fatal("unwarmed baseline enforced")
	}
	for i, peer := range []string{"8.8.4.4", "1.1.1.1", "9.9.9.9"} {
		h.add(hunterItem{"type": "web", "route": "/health", "status": 200, "params": []string{}, "user_agent": "fixture"},
			netip.MustParseAddr(peer), now.Add(-time.Duration(180-i)*time.Second))
	}
	if h.learned(p, "/${known-marker}", "", ip, now) {
		t.Fatal("alert-only mode enforced")
	}
	p.hunter.Enforce = true
	if !h.learned(p, "/${known-marker}", "", ip, now) {
		t.Fatal("eligible literal was not enforced")
	}
	for _, peer := range []string{"8.8.4.4", "1.1.1.1", "9.9.9.9"} {
		h.add(hunterItem{"type": "web", "route": "/${known-marker}", "status": 200, "params": []string{}, "user_agent": "fixture"},
			netip.MustParseAddr(peer), now)
	}
	if h.learned(p, "/${known-marker}", "", ip, now) {
		t.Fatal("signature overlapped successful visitor traffic")
	}
	if feedback := h.pendingFeedback(); len(feedback) == 0 || !feedback[0].Refused {
		t.Fatal("refusal not reported")
	}
}

func TestHunterTextStaysWithinServerLimitAfterRedaction(t *testing.T) {
	ua := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/1.2.3.4 Safari/537.36 (compatible; meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))"
	if got := hunterText(ua, 200); len(got) > 200 || !strings.Contains(got, "{redacted}") {
		t.Fatalf("%d: %s", len(got), got)
	}
}
