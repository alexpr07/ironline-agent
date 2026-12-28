package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const challengePrefix = "/_ironline/challenge"
const passCookie = "_ironline_pass"
const passLifetime = time.Hour

var challengeTicket = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)
var challengeHostPattern = regexp.MustCompile(`^[a-z0-9.\[\]:-]{1,253}$`)
var challengeProof = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,9})$`)

type browserChallenge struct {
	peer    netip.Addr
	host    string
	next    string
	expires time.Time
}

type wafChallenges struct {
	mu      sync.Mutex
	key     [32]byte
	tickets map[string]browserChallenge
	sweep   time.Time
}

func newWAFChallenges() *wafChallenges {
	c := &wafChallenges{tickets: make(map[string]browserChallenge)}
	rand.Read(c.key[:])
	return c
}

func randomChallengeID() string {
	var random [24]byte
	rand.Read(random[:])
	return base64.RawURLEncoding.EncodeToString(random[:])
}

func challengeHost(r *http.Request) string {
	host := wafField(r, "X-Original-Host", "X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	host = strings.ToLower(host)
	if !challengeHostPattern.MatchString(host) {
		return ""
	}
	return host
}

func challengeReturn(uri string) bool {
	if len(uri) > 2048 || !strings.HasPrefix(uri, "/") || strings.ContainsAny(uri, "\\\r\n\t#") {
		return false
	}
	target, err := url.ParseRequestURI(uri)
	if err != nil || target.IsAbs() || target.Host != "" {
		return false
	}
	href := decoded(target.EscapedPath(), false)
	return !strings.HasPrefix(href, "//") && !strings.ContainsAny(href, "\\\x00\r\n\t") &&
		path.Clean(href) != "/_ironline" && !strings.HasPrefix(path.Clean(href), "/_ironline/")
}

func (c *wafChallenges) issue(ip netip.Addr, host, uri string, now time.Time) string {
	if !ip.IsValid() || ip.Zone() != "" || host == "" || !challengeReturn(uri) {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !now.Before(c.sweep) {
		for key, ticket := range c.tickets {
			if !now.Before(ticket.expires) {
				delete(c.tickets, key)
			}
		}
		c.sweep = now.Add(15 * time.Second)
	}
	if len(c.tickets) >= 2048 {
		return ""
	}
	key := randomChallengeID()
	c.tickets[key] = browserChallenge{ip, host, uri, now.Add(2 * time.Minute)}
	return key
}

func (c *wafChallenges) find(key string, r *http.Request, consume bool) (browserChallenge, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ticket, ok := c.tickets[key]
	if !ok || ticket.peer != wafPeer(r) || ticket.host != challengeHost(r) || !time.Now().Before(ticket.expires) {
		return browserChallenge{}, false
	}
	if consume {
		delete(c.tickets, key)
	}
	return ticket, true
}

func (c *wafChallenges) sign(ip netip.Addr, host, expiry string) []byte {
	mac := hmac.New(sha256.New, c.key[:])
	io.WriteString(mac, "ironline-pass-v1\n"+ip.String()+"\n"+host+"\n"+expiry)
	return mac.Sum(nil)
}

func (c *wafChallenges) hasPass(r *http.Request, ip netip.Addr, now time.Time) bool {
	cookie, err := r.Cookie(passCookie)
	host := challengeHost(r)
	if err != nil || !ip.IsValid() || ip.Zone() != "" || host == "" || len(cookie.Value) > 64 {
		return false
	}
	expiry, signature, ok := strings.Cut(cookie.Value, ".")
	until, timeErr := strconv.ParseInt(expiry, 10, 64)
	if !ok || timeErr != nil || until <= now.Unix() || until > now.Add(passLifetime).Unix() {
		return false
	}
	tag, err := base64.RawURLEncoding.DecodeString(signature)
	return err == nil && hmac.Equal(tag, c.sign(ip, host, expiry))
}

func validProof(ticket, proof string) bool {
	if !challengeTicket.MatchString(ticket) || !challengeProof.MatchString(proof) {
		return false
	}
	sum := sha256.Sum256([]byte(ticket + ":" + proof))
	return sum[0] == 0 && sum[1] < 4
}

func (c *wafChallenges) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path == "/challenge" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		key := r.URL.Query().Get("ticket")
		if _, ok := c.find(key, r, false); !challengeTicket.MatchString(key) || !ok {
			http.Error(w, "Challenge expired or invalid. Reload the original page.", http.StatusGone)
			return
		}
		nonce := randomChallengeID()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+
			"'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		challengePage.Execute(w, struct{ Nonce, Ticket string }{nonce, key})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if site := r.Header.Get("Sec-Fetch-Site"); media != "application/json" || site != "" && site != "same-origin" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var answer struct {
		Ticket string `json:"ticket"`
		Proof  string `json:"proof"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&answer) != nil || decoder.Decode(&struct{}{}) != io.EOF || !validProof(answer.Ticket, answer.Proof) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ticket, ok := c.find(answer.Ticket, r, true)
	if !ok {
		w.WriteHeader(http.StatusGone)
		return
	}
	expiry := time.Now().Add(passLifetime)
	stamp := strconv.FormatInt(expiry.Unix(), 10)
	value := stamp + "." + base64.RawURLEncoding.EncodeToString(c.sign(ticket.peer, ticket.host, stamp))
	http.SetCookie(w, &http.Cookie{Name: passCookie, Value: value, Path: "/", MaxAge: int(passLifetime.Seconds()),
		Expires: expiry, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		Next string `json:"next"`
	}{ticket.next})
}

var challengePage = template.Must(template.New("challenge").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verify your browser · IronLine</title>
<style nonce="{{.Nonce}}">
  html { color-scheme: dark; }
  body { display: grid; place-items: center; min-height: 100vh; box-sizing: border-box; margin: 0;
    padding: 1rem; background: #0b1321; color: #e4ecf4; font: 1rem/1.6 system-ui, sans-serif; }
  main { max-width: 34rem; padding: clamp(1.25rem, 6vw, 2.5rem); border: 1px solid #52677d;
    border-radius: .8rem; background: #111e30; }
  h1 { margin: 0; font-size: clamp(1.6rem, 6vw, 2.1rem); color: #a5f3c7; }
</style>
</head>
<body>
<main data-ticket="{{.Ticket}}">
<h1>Verifying your browser</h1>
<p id="status" role="status">Checking your request before continuing.</p>
<noscript>This check requires JavaScript. Enable it and reload the original page.</noscript>
</main>
<script nonce="{{.Nonce}}">
(async () => {
  const status = document.getElementById('status');
  try {
    if (!window.crypto?.subtle) throw new Error();
    const ticket = document.querySelector('main').dataset.ticket;
    const encoder = new TextEncoder();
    const deadline = Date.now() + 12000;
    for (let counter = 0; counter < 262144 && Date.now() < deadline; counter += 32) {
      const batch = await Promise.all(Array.from({ length: 32 }, (_, i) =>
        crypto.subtle.digest('SHA-256', encoder.encode(ticket + ':' + (counter + i)))));
      const match = batch.findIndex((buffer) => { const a = new Uint8Array(buffer); return a[0] === 0 && a[1] < 4; });
      if (match < 0) continue;
      const response = await fetch('/_ironline/challenge/verify', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin', redirect: 'error',
        body: JSON.stringify({ ticket, proof: String(counter + match) })
      });
      if (!response.ok) throw new Error();
      const result = await response.json();
      const next = new URL(result.next, location.origin);
      if (next.origin !== location.origin) throw new Error();
      location.replace(next.href);
      return;
    }
  } catch {}
  status.textContent = 'Verification could not finish. Reload the original page or contact the site owner.';
})();
</script>
</body>
</html>`))
