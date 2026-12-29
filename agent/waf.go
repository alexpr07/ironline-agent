package main

import (
	"context"
	"crypto/rand"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxWAFBody = 16 << 10

var wafPrefix = regexp.MustCompile(`^/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*$`)
var socketName = regexp.MustCompile(`^/run/ironline/[A-Za-z0-9_-]+\.sock$`)
var sqlPattern = regexp.MustCompile(`\bunion\s+(?:all\s+)?select\b|['"]\s*(?:or|and)\s+(?:['"]?1['"]?\s*=\s*['"]?1\b|['"]?0['"]?\s*=\s*['"]?0\b)|;\s*(?:select|insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+table)\b|\b(?:sleep|benchmark)\s*\(|\binformation_schema\s*\.`)
var shellPattern = regexp.MustCompile("(?:[;&|]\\s*|\\$\\(\\s*|`\\s*)(?:/bin/)?(?:sh|bash|dash|curl|wget|id|whoami|cat|nc|socat)\\b")
var scriptPattern = regexp.MustCompile(`<\s*script(?:[\s>/]|$)|<\s*(?:img|svg|body)\b[^>]{0,180}\bon(?:error|load|click)\s*=|(?:src|href)\s*=\s*["']?\s*javascript:`)
var sensitiveRoutePattern = regexp.MustCompile(`(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.git/config|\.aws/credentials|docker-compose\.ya?ml|config/secrets\.ya?ml|wp-config\.php|webshell\.php)(?:/|$)`)

func validWAFPrefix(prefix string) bool {
	return len(prefix) <= 160 && wafPrefix.MatchString(prefix) && path.Clean(prefix) == prefix
}

func validWAFListen(value string) bool {
	if socketName.MatchString(value) {
		return true
	}
	addr, err := netip.ParseAddrPort(value)
	return err == nil && addr.Addr().IsLoopback() && addr.Port() > 1023
}

func decoded(value string, plus bool) string {
	decode := url.PathUnescape
	if plus {
		decode = url.QueryUnescape
	}
	for range 2 {
		if !strings.ContainsAny(value, "%+") {
			break
		}
		next, err := decode(value)
		if err != nil || next == value {
			break
		}
		value = next
	}
	return value
}

func excludedWAF(uri string, prefixes []string) bool {
	raw, _, _ := strings.Cut(uri, "?")
	if !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "%\\") {
		return false
	}
	clean := path.Clean(raw)
	if raw != clean && raw != clean+"/" {
		return false
	}
	for _, prefix := range prefixes {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return false
}

func classifyWAF(value string) string {
	if strings.Contains(value, "../") || strings.Contains(value, `..\`) ||
		strings.Contains(value, "/etc/passwd") || strings.Contains(value, "/.env") ||
		strings.Contains(value, "/.git/config") || strings.Contains(value, "/wp-config.php") ||
		strings.Contains(value, "/webshell.php") || sensitiveRoutePattern.MatchString(value) {
		return "traversal"
	}
	if strings.Contains(value, "169.254.169.254") {
		return "ssrf"
	}
	if strings.Contains(value, "${jndi:") || strings.Contains(value, "php://") || strings.Contains(value, "/bin/sh") ||
		(strings.ContainsAny(value, ";|`$") || strings.Contains(value, "&&") || strings.Contains(value, "& ")) && shellPattern.MatchString(value) {
		return "command"
	}
	if (strings.Contains(value, "<") || strings.Contains(value, "javascript:")) && scriptPattern.MatchString(value) {
		return "xss"
	}
	if (strings.ContainsAny(value, "'\";(") || strings.Contains(value, "union") || strings.Contains(value, "information_schema")) &&
		sqlPattern.MatchString(value) {
		return "sql"
	}
	return ""
}

func inspectWAF(uri string, hints []string, body string) (signal, surface string) {
	route, query, _ := strings.Cut(uri, "?")
	for i, value := range []string{route, query, body} {
		if found := classifyWAF(strings.ToLower(decoded(value, i != 0))); found != "" {
			return found, [...]string{"path", "query", "body"}[i]
		}
	}
	for _, value := range hints {
		if found := classifyWAF(strings.ToLower(decoded(value, false))); found != "" {
			return found, "header"
		}
	}
	return "", ""
}

func wafField(r *http.Request, primary, fallback string) string {
	if value := r.Header.Get(primary); value != "" {
		return value
	}
	return r.Header.Get(fallback)
}

func activeWAF(mode string) bool {
	return mode == "monitor" || mode == "challenge" || mode == "enforce"
}

func wafPeer(r *http.Request) netip.Addr {
	ip, _ := netip.ParseAddr(strings.TrimSpace(wafField(r, "X-Real-IP", "X-Forwarded-For")))
	return ip.Unmap()
}

func wafHandler(current func() profile, output chan<- sighting, hunting ...*hunterState) http.Handler {
	return wafHandlerWithClock(current, output, time.Now, hunting...)
}

func wafHandlerWithClock(current func() profile, output chan<- sighting, clock func() time.Time, hunting ...*hunterState) http.Handler {
	challenges := newWAFChallenges()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		p := current()
		if r.URL.Path == "/challenge" || r.URL.Path == "/challenge/verify" {
			if p.mode == "off" || p.wafMode != "challenge" || !clock().Before(p.wafUntil) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			challenges.serve(w, r)
			return
		}
		if r.URL.Path != "/check" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if p.mode == "off" || !activeWAF(p.wafMode) || !clock().Before(p.wafUntil) {
			return
		}
		ip := wafPeer(r)
		if ip.IsValid() && (ip.IsLoopback() || inPrefixes(ip, p.local) || public(ip) && p.allows(ip, "in")) {
			return
		}
		uri := wafField(r, "X-Original-URI", "X-Forwarded-Uri")
		if !strings.HasPrefix(uri, "/") || len(uri) > 8192 || excludedWAF(uri, p.wafExclusions) {
			return
		}
		var body string
		if r.Method == http.MethodPost && r.ContentLength <= maxWAFBody {
			if data, err := io.ReadAll(io.LimitReader(r.Body, maxWAFBody+1)); err == nil && len(data) <= maxWAFBody {
				body = string(data)
			}
		}
		hints := []string{r.Header.Get("X-Original-Method"), r.UserAgent(), wafField(r, "X-Original-Host", "X-Forwarded-Host"), r.Host}
		latest := current()
		if clock().Before(latest.wafUntil) && latest.denies(ip) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		signal, surface := inspectWAF(uri, hints, body)
		if signal == "" && len(hunting) != 0 && public(ip) && r.Context().Err() == nil {
			latest := current()
			now := clock()
			method := ""
			if len(r.Header.Values("X-Original-Method")) == 1 {
				method = hints[0]
			}
			if latest.mode != "off" && activeWAF(latest.wafMode) && now.Before(latest.wafUntil) &&
				!excludedWAF(uri, latest.wafExclusions) && hunting[0].learnedRequest(latest, uri, method, hints[1], ip, now) &&
				latest.hunterEpoch == current().hunterEpoch {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if latest.hunter != nil && latest.mode != "off" && now.Before(latest.wafUntil) && !latest.allows(ip, "in") &&
				!excludedWAF(uri, latest.wafExclusions) {
				if id := hunting[0].webCheck(ip, uri, hints[0], hints[2], hints[1], now); id != "" {
					w.Header().Set("X-IronLine-Event", id)
				}
			}
		}
		if signal == "" || r.Context().Err() != nil || !clock().Before(p.wafUntil) {
			return
		}
		latest = current()
		if latest.mode == "off" || latest.wafMode == "off" || !clock().Before(latest.wafUntil) ||
			excludedWAF(uri, latest.wafExclusions) ||
			ip.IsValid() && (inPrefixes(ip, latest.local) || public(ip) && latest.allows(ip, "in")) {
			return
		}
		blocked := latest.wafMode == "enforce"
		now := clock()
		status := http.StatusOK
		if blocked {
			status = http.StatusForbidden
		} else if latest.wafMode == "challenge" && !challenges.hasPass(r, ip, now) {
			status = http.StatusTooManyRequests
		}
		if public(ip) && !latest.allows(ip, "in") {
			evidence := newWAFEvidence(uri, surface, r.Header.Get("X-Original-Method"), now, status)
			evidence.Site = wafSite(hints[2])
			evidence.Signal = signal
			evidence.EventID = rand.Text()
			if surface == "body" {
				evidence.BodyType = wafBodyType(r.Header.Get("Content-Type"))
			}
			evidence.Field, evidence.Match = describeWAF(uri, body, hints, surface, signal, evidence.BodyType)
			hit := sighting{event: defenseEvent{Kind: "waf-attack", IP: ip, Count: 1, Signal: signal, Blocked: blocked,
				WAF: evidence},
				fast: blocked}
			select {
			case output <- hit:
				w.Header().Set("X-IronLine-Event", evidence.EventID)
			default:
			}
		}
		if blocked {
			w.WriteHeader(http.StatusForbidden)
		} else if status == http.StatusTooManyRequests {
			w.Header().Set("X-IronLine-Challenge", "1")
			if r.Header.Get("X-Original-Method") == "GET" {
				if ticket := challenges.issue(ip, challengeHost(r), uri, time.Now()); ticket != "" {
					w.Header().Set("X-IronLine-Ticket", ticket)
				}
			}
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
}

func openWAF(cfg config) (net.Listener, error) {
	if !strings.HasPrefix(cfg.wafListen, "/") {
		return net.Listen("tcp", cfg.wafListen)
	}
	group, err := user.LookupGroup(cfg.wafGroup)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("unix", cfg.wafListen)
	if err != nil {
		return nil, err
	}
	if err = os.Chown(cfg.wafListen, -1, gid); err == nil {
		err = os.Chmod(cfg.wafListen, 0660)
	}
	if err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func serveWAF(ctx context.Context, cfg config, guard *defenseGuard, output chan<- sighting, hunting ...*hunterState) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	var server *http.Server
	var retry time.Time
	stop := func() {
		if server != nil {
			server.Close()
			server = nil
		}
	}
	defer stop()
	for {
		p := guard.current()
		active := p.mode != "off" && activeWAF(p.wafMode) && time.Now().Before(p.wafUntil)
		if !active {
			stop()
		} else if server == nil && time.Now().After(retry) {
			listener, err := openWAF(cfg)
			if err != nil {
				retry = time.Now().Add(10 * time.Second)
				log.Print("Local WAF listener unavailable; check socket ownership, group, or occupied port")
			} else {
				server = &http.Server{Handler: wafHandler(guard.current, output, hunting...), ReadHeaderTimeout: 100 * time.Millisecond,
					ReadTimeout: 150 * time.Millisecond, WriteTimeout: 200 * time.Millisecond, IdleTimeout: time.Second, MaxHeaderBytes: 16 << 10}
				go server.Serve(listener)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
