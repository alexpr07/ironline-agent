package main

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWAFBrowserChallenge(t *testing.T) {
	p := profile{mode: "enforce", wafMode: "challenge", wafUntil: time.Now().Add(time.Minute)}
	events := make(chan sighting, 32)
	handler := wafHandler(func() profile { return p }, events)
	const ip = "8.8.4.4"
	const host = "site.example.test:443"
	const target = "/webshell.php?from=fixture"
	request := func(method, path, body, peer, origin, cookie, original string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Real-IP", peer)
		r.Header.Set("X-Original-Host", origin)
		r.Header.Set("X-Original-URI", original)
		r.Header.Set("X-Original-Method", "GET")
		r.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, r)
		return res
	}
	check := func(peer, origin, cookie, original string) *httptest.ResponseRecorder {
		return request("GET", "/check", "", peer, origin, cookie, original)
	}
	if benign := check(ip, host, "", "/normal"); benign.Code != 200 {
		t.Fatalf("benign request was challenged: %d", benign.Code)
	}
	result := check(ip, host, "", target)
	ticket := result.Header().Get("X-IronLine-Ticket")
	if result.Code != 429 || result.Header().Get("X-IronLine-Challenge") != "1" || !challengeTicket.MatchString(ticket) {
		t.Fatalf("missing 429 challenge: %d, %v", result.Code, result.Header())
	}
	if event := <-events; event.fast || event.event.Blocked || event.event.Kind != "waf-attack" {
		t.Fatal("challenge must only report an observation")
	}
	page := request("GET", "/challenge?ticket="+ticket, "", ip, host, "", "")
	if page.Code != 200 || !strings.Contains(page.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
		page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), `data-ticket="`+ticket+`"`) ||
		strings.Contains(page.Body.String(), target) {
		t.Fatalf("invalid challenge page: %d / %v", page.Code, page.Header())
	}
	verify := func(peer, origin, proof string) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]string{"ticket": ticket, "proof": proof})
		if err != nil {
			t.Fatal(err)
		}
		return request("POST", "/challenge/verify", string(body), peer, origin, "", "")
	}
	if verify(ip, host, "not-a-proof").Code != 400 {
		t.Fatal("invalid proof accepted")
	}
	var proof string
	for i := 0; i < 1000000; i++ {
		if attempt := strconv.Itoa(i); validProof(ticket, attempt) {
			proof = attempt
			break
		}
	}
	if proof == "" {
		t.Fatal("test proof not found within budget")
	}
	if verify("8.8.8.8", host, proof).Code != 410 || verify(ip, "other.example", proof).Code != 410 {
		t.Fatal("proof should be bound to original peer and host")
	}
	verified := verify(ip, host, proof)
	var payload struct{ Next string }
	cookies := verified.Result().Cookies()
	if verified.Code != 200 || json.Unmarshal(verified.Body.Bytes(), &payload) != nil || payload.Next != target || len(cookies) != 1 {
		t.Fatalf("unexpected verification response: %d %s", verified.Code, verified.Body.String())
	}
	pass := cookies[0]
	if pass.Name != passCookie || pass.Path != "/" || !pass.Secure || !pass.HttpOnly ||
		pass.SameSite != http.SameSiteLaxMode || pass.MaxAge != 3600 {
		t.Fatalf("invalid cookie attributes: %+v", pass)
	}
	cookie := pass.Name + "=" + pass.Value
	if verify(ip, host, proof).Code != 410 || check(ip, host, cookie, target).Code != 200 ||
		check("8.8.8.8", host, cookie, target).Code != 429 || check(ip, "other.example", cookie, target).Code != 429 ||
		check(ip, host, cookie+"x", target).Code != 429 {
		t.Fatal("challenge replay, cookie validity, or binding did not behave as expected")
	}
	unsafe := httptest.NewRequest("GET", "/check", nil)
	unsafe.Header.Set("X-Real-IP", ip)
	unsafe.Header.Set("X-Original-URI", target)
	unsafe.Header.Set("X-Original-Method", "POST")
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, unsafe)
	if res.Code != 429 || res.Header().Get("X-IronLine-Ticket") != "" {
		t.Fatal("non-GET request should not receive a replay ticket")
	}
	p.wafMode = "enforce"
	if check(ip, host, cookie, target).Code != 403 || request("GET", "/challenge?ticket="+ticket, "", ip, host, "", "").Code != 503 {
		t.Fatal("challenge pass or endpoints remained active in Enforce")
	}
	p.wafMode = "monitor"
	if check(ip, host, "", target).Code != 200 {
		t.Fatal("Monitor must remain observational")
	}
}

func TestWAFChallengeRedirectAndExpiry(t *testing.T) {
	for _, input := range []string{"https://other.example/", "//other.example/", "/%2fother.example", "/%252fother.example",
		"/%5cother.example", "/_ironline/challenge", "/nested/../_ironline/challenge", "/hello#fragment", "/bad\r\nheader"} {
		if challengeReturn(input) {
			t.Fatalf("unsafe return allowed: %q", input)
		}
	}
	if !challengeReturn("/valid?next=%2Fhelp") {
		t.Fatal("relative request URI rejected")
	}
	now := time.Now()
	c := newWAFChallenges()
	peer := netip.MustParseAddr("8.8.4.4")
	req := httptest.NewRequest("GET", "https://example.test/check", nil)
	req.Header.Set("X-Real-IP", peer.String())
	host := challengeHost(req)
	stamp := strconv.FormatInt(now.Add(-time.Second).Unix(), 10)
	req.AddCookie(&http.Cookie{Name: passCookie, Value: stamp + "." + base64.RawURLEncoding.EncodeToString(c.sign(peer, host, stamp))})
	if c.hasPass(req, peer, now) {
		t.Fatal("valid but expired cookie accepted")
	}
	if hmac.Equal(c.sign(peer, host, stamp), newWAFChallenges().sign(peer, host, stamp)) {
		t.Fatal("cookie signing key reused across listeners")
	}
	expired := c.issue(peer, host, "/path", now.Add(-3*time.Minute))
	if _, ok := c.find(expired, req, false); ok {
		t.Fatal("expired ticket accepted")
	}
}
