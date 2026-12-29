package main

import (
	"crypto/sha256"
	"encoding/json"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const wafLogWindow = 15 * time.Second

func collectWAF(events []defenseEvent, hit defenseEvent, budget *int) []defenseEvent {
	for i := range events {
		event := &events[i]
		if event.WAF != nil && event.IP == hit.IP && event.Blocked == hit.Blocked {
			event.Count = min(1024, event.Count+1)
			if len(event.WAFMore) < 7 && *budget > 0 {
				event.WAFMore = append(event.WAFMore, hit.WAF)
				*budget--
			}
			return events
		}
	}
	if len(events) < 24 && *budget > 0 {
		*budget--
		return append(events, hit)
	}
	return events
}

type wafEvidence struct {
	Surface     string     `json:"surface"`
	Method      string     `json:"method"`
	Path        string     `json:"path"`
	At          int64      `json:"at"`
	CheckStatus int        `json:"check_status"`
	BodyType    string     `json:"body_type,omitempty"`
	Access      *wafAccess `json:"access,omitempty"`
	Site        string     `json:"site,omitempty"`
	Field       string     `json:"field,omitempty"`
	Match       string     `json:"match,omitempty"`
	Signal      string     `json:"signal,omitempty"`
	EventID     string     `json:"event_id,omitempty"`

	target, route [32]byte
}

type wafAccess struct {
	Status *int `json:"status,omitempty"`
	Before int  `json:"before"`
	After  int  `json:"after"`
	Linked bool `json:"linked,omitempty"`
}

var wafFieldName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\[\]-]{0,47}$`)
var wafHostname = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,118}[a-z0-9])?$`)
var wafProbeSegment = regexp.MustCompile(`(?i)^(?:\.env\.[a-z0-9_-]{1,24}|credentials|docker-compose\.ya?ml|secrets\.ya?ml)$`)
var wafLogLink = regexp.MustCompile(`^([A-Z2-7]{26}) ([1-5][0-9]{2})$`)
var wafTraversal = regexp.MustCompile(`\.\.[/\\]|/etc/passwd|/\.env|/\.git/config|/wp-config\.php|/webshell\.php`)
var wafCommand = regexp.MustCompile(`\$\{jndi:|php://|/bin/sh`)
var wafScriptExcerpt = regexp.MustCompile(`(?i)^<\s*(?:script|img|svg|body)\b|javascript:`)

func wafSite(raw string) string {
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.ToLower(strings.TrimSuffix(raw, "."))
	if wafHostname.MatchString(raw) {
		return raw
	}
	if ip, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil && ip.Zone() == "" {
		return ip.String()
	}
	return ""
}

func wafExcerpt(value, signal string) string {
	var match string
	for _, re := range map[string][]*regexp.Regexp{
		"traversal": {sensitiveRoutePattern, wafTraversal}, "command": {wafCommand, shellPattern},
		"sql": {sqlPattern}, "xss": {scriptPattern},
	}[signal] {
		lower := strings.Map(func(c rune) rune {
			if c >= 'A' && c <= 'Z' {
				return c + ('a' - 'A')
			}
			return c
		}, value)
		if loc := re.FindStringIndex(lower); loc != nil && loc[1] <= len(value) {
			match = value[loc[0]:loc[1]]
			break
		}
	}
	if signal == "ssrf" && strings.Contains(value, "169.254.169.254") {
		match = "169.254.169.254"
	}
	// The XSS detector can span arbitrary tag attributes; keep just the matched tag or scheme.
	if signal == "xss" {
		match = wafScriptExcerpt.FindString(match)
		if strings.EqualFold(match, "<script") && strings.Contains(strings.ToLower(value), "<script>") {
			match += ">"
		}
	}
	if len(match) > 80 {
		return ""
	}
	for _, c := range match {
		if c < 32 || c > 126 {
			return ""
		}
	}
	return match
}

func describeWAF(uri, body string, hints []string, surface, signal, bodyType string) (string, string) {
	safeField := func(key string) string {
		if wafFieldName.MatchString(key) {
			return key
		}
		return ""
	}
	check := func(value string) string { return wafExcerpt(decoded(value, true), signal) }
	form := func(value string) (string, string) {
		for part := range strings.SplitSeq(value, "&") {
			name, input, _ := strings.Cut(part, "=")
			if match := check(input); match != "" {
				return safeField(decoded(name, true)), match
			}
			if match := check(name); match != "" {
				return "", match
			}
		}
		return "", ""
	}
	route, query, _ := strings.Cut(uri, "?")
	switch surface {
	case "path":
		return "", wafExcerpt(decoded(route, false), signal)
	case "query":
		return form(query)
	case "body":
		if bodyType == "form" || bodyType == "" {
			if field, match := form(body); match != "" {
				return field, match
			}
		}
		if bodyType == "json" {
			var value any
			if json.Unmarshal([]byte(body), &value) == nil {
				var find func(any, string, int) (string, string)
				find = func(item any, field string, depth int) (string, string) {
					if depth < 8 {
						switch nested := item.(type) {
						case string:
							return safeField(field), check(nested)
						case map[string]any:
							keys := make([]string, 0, len(nested))
							for key := range nested {
								keys = append(keys, key)
							}
							slices.Sort(keys)
							for _, key := range keys {
								if name, match := find(nested[key], key, depth+1); match != "" {
									return name, match
								}
							}
						case []any:
							for _, child := range nested {
								if name, match := find(child, field, depth+1); match != "" {
									return name, match
								}
							}
						}
					}
					return "", ""
				}
				if field, match := find(value, "", 0); match != "" {
					return field, match
				}
			}
		}
		return "", check(body)
	case "header":
		for i, value := range hints {
			if match := wafExcerpt(decoded(value, false), signal); match != "" && i < 4 {
				return [...]string{"Method", "User-Agent", "Host", "Local-Host"}[i], match
			}
		}
	}
	return "", ""
}

func wafMethod(method string) string {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return method
	}
	return ""
}

func wafBodyType(contentType string) string {
	media, _, _ := strings.Cut(contentType, ";")
	media = strings.ToLower(strings.TrimSpace(media))
	switch {
	case media == "application/x-www-form-urlencoded":
		return "form"
	case media == "application/json" || strings.HasPrefix(media, "application/") && strings.HasSuffix(media, "+json"):
		return "json"
	case media == "text/plain":
		return "text"
	}
	return ""
}

func wafSafePath(route, surface string) string {
	if route == "/" {
		return "/"
	}
	parts := strings.SplitN(strings.TrimPrefix(route, "/"), "/", 9)
	for i, part := range parts {
		switch part {
		case "api", "admin", "login", "logout", "search", "form", "index.php", "wp-login.php",
			"wp-admin", "wp-json", "xmlrpc.php", "wp-config.php", ".env", ".git", "config", "webshell.php", "backup", ".aws":
		default:
			if surface != "path" || !wafProbeSegment.MatchString(part) {
				parts[i] = "[redacted]"
			}
		}
	}
	for len(strings.Join(parts, "/")) >= 180 {
		parts = parts[:len(parts)-1]
	}
	return "/" + strings.Join(parts, "/")
}

func newWAFEvidence(uri, surface, method string, now time.Time, status int) *wafEvidence {
	route, _, _ := strings.Cut(uri, "?")
	return &wafEvidence{Surface: surface, Method: wafMethod(method), Path: wafSafePath(route, surface), At: now.Unix(),
		CheckStatus: status, target: sha256.Sum256([]byte(uri)), route: sha256.Sum256([]byte(route))}
}

type accessRecord struct {
	ip            netip.Addr
	method        string
	at            time.Time
	status        int
	target, route [32]byte
	site, id      string
}

type wafLog struct {
	matched atomic.Int64
	mu      sync.Mutex
	rows    [2048]accessRecord
	next    int
}

func (l *wafLog) add(line string) {
	if m := wafLogLink.FindStringSubmatch(line); m != nil {
		status, _ := strconv.Atoi(m[2])
		l.push(accessRecord{id: m[1], status: status, at: time.Now()})
		return
	}
	m := accessLine.FindStringSubmatch(line)
	if m == nil || !strings.HasPrefix(m[4], "/") {
		return
	}
	ip, err := netip.ParseAddr(m[1])
	at, badTime := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
	status, _ := strconv.Atoi(m[5])
	if err != nil || !public(ip.Unmap()) || badTime != nil || status < 100 || status > 599 || wafMethod(m[3]) == "" {
		return
	}
	route, _, _ := strings.Cut(m[4], "?")
	var site string
	prefix, _, _ := strings.Cut(line, "[")
	if fields := strings.Fields(prefix); len(fields) == 4 {
		site = wafSite(fields[0])
	}
	l.push(accessRecord{ip: ip.Unmap(), method: m[3], at: at, status: status,
		target: sha256.Sum256([]byte(m[4])), route: sha256.Sum256([]byte(route)), site: site})
}

func (l *wafLog) push(row accessRecord) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rows[l.next] = row
	l.next = (l.next + 1) % len(l.rows)
}

func (l *wafLog) correlate(ip netip.Addr, hit wafEvidence) *wafAccess {
	l.mu.Lock()
	defer l.mu.Unlock()
	info := &wafAccess{}
	match, status := 0, 0
	found := false
	linked := 0
	for _, row := range l.rows {
		if hit.EventID != "" && row.id == hit.EventID && row.at.Sub(time.Unix(hit.At, 0)).Abs() <= 120*time.Second {
			linked = row.status
			found = true
			continue
		}
		if row.ip != ip || row.method != hit.Method || row.route != hit.route ||
			(row.site != "" && row.site != hit.Site) {
			continue
		}
		delta := row.at.Sub(time.Unix(hit.At, 0))
		if delta < -wafLogWindow || delta > wafLogWindow {
			continue
		}
		found = true
		if delta >= -time.Second && delta <= time.Second && row.target == hit.target {
			status = row.status
			match++
			continue
		}
		if delta < 0 {
			info.Before++
		} else if delta > 0 {
			info.After++
		}
	}
	if !found {
		return nil
	}
	if linked != 0 {
		info.Status, info.Linked = &linked, true
	} else if match == 1 {
		info.Status = &status
	}
	if info.Status != nil {
		l.matched.Store(time.Now().Unix())
	}
	return info
}

type wafLateStatus struct {
	ID     string     `json:"id"`
	IP     netip.Addr `json:"ip"`
	Status int        `json:"status"`
}

type wafPendingEvent struct {
	at int64
	ip netip.Addr
}

func (l *wafLog) late(pending map[string]wafPendingEvent, now time.Time) []wafLateStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []wafLateStatus
	for id, event := range pending {
		if now.Unix()-event.at > 120 {
			delete(pending, id)
			continue
		}
		for _, row := range l.rows {
			if row.id == id && row.at.Unix() >= event.at && row.at.Unix()-event.at <= 120 {
				out = append(out, wafLateStatus{id, event.ip, row.status})
				l.matched.Store(now.Unix())
				break
			}
		}
		if len(out) == 24 {
			break
		}
	}
	return out
}
