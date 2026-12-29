package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type hunterSignature struct {
	ID, Field, Literal string
}

type hunterCondition struct {
	Method    string `json:"method"`
	Parameter string `json:"parameter,omitempty"`
}

var hunterParameter = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{1,30}$`)

func (c *hunterCondition) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(fields["method"], &c.Method) != nil ||
		wafMethod(c.Method) == "" || (len(fields) != 1 && len(fields) != 2) {
		return fmt.Errorf("invalid learned method")
	}
	if len(fields) == 2 && (json.Unmarshal(fields["parameter"], &c.Parameter) != nil || !hunterParameter.MatchString(c.Parameter)) {
		return fmt.Errorf("invalid learned parameter")
	}
	return nil
}

type hunterPolicy struct {
	DigestSeconds    int                        `json:"digest_seconds"`
	LearningSeconds  int                        `json:"learning_seconds"`
	MaxItems         int                        `json:"max_items"`
	MaxBytes         int                        `json:"max_bytes"`
	BaselineVisitors int                        `json:"baseline_visitors"`
	Signatures       []hunterSignature          `json:"signatures"`
	Conditions       map[string]hunterCondition `json:"conditions,omitempty"`
	Enforce          bool                       `json:"enforce"`
}

type hunterFeedback struct {
	ID      string `json:"id"`
	Actor   string `json:"actor"`
	Refused bool   `json:"refused"`
}

type hunterItem map[string]any
type hunterObservation struct {
	item hunterItem
	ip   netip.Addr
	at   time.Time
}
type hunterVisitor struct {
	First, Last time.Time
	Requests    int
}

type hunterState struct {
	mu            sync.Mutex
	saveMu        sync.Mutex
	digestMu      sync.Mutex
	siteRoots     map[string]string
	rows          [8192]hunterObservation
	next          int
	baseline      map[hunterWebKey]time.Time
	saturated     time.Time
	logins        map[string]time.Time
	pendingWeb    map[string]hunterObservation
	visitors      map[netip.Addr]hunterVisitor
	reviewed      map[string]time.Time
	aged          map[string]time.Time
	feedback      map[hunterFeedback]time.Time
	sent          map[hunterFeedback]bool
	lastSubmit    time.Time
	pending       []hunterDelivery
	enrollment    string
	ready         time.Time
	behavior      map[netip.Addr]hunterBehavior
	behaviorEpoch uint64
}

type hunterDenial struct {
	id string
	at time.Time
}

type hunterBehavior struct {
	hits  [3]hunterDenial
	count int
	until time.Time
}

type hunterWebKey struct {
	IP                      netip.Addr
	Site, Route, Params, UA string
}

func hunterSite(raw string) string {
	site := wafSite(raw)
	if _, err := netip.ParseAddr(site); site == "" || err == nil {
		return "unrecorded"
	}
	return site
}

var hunterRouteMarkers = strings.NewReplacer("{id}", "", "{redacted}", "")

func notableWeb(item hunterItem) bool {
	if item["_known"] == true {
		return false
	}
	status, _ := item["status"].(int)
	route := item["route"].(string)
	literal := hunterRouteMarkers.Replace(route)
	return status >= 400 || item["method"] != "GET" || len(item["params"].([]string)) != 0 ||
		strings.ContainsAny(literal, "${};[]") || strings.HasSuffix(route, ".php") || strings.HasSuffix(route, ".cgi")
}

func (h *hunterState) webCheck(ip netip.Addr, target, method, host, ua string, now time.Time) string {
	method, host, ua = wafMethod(method), hunterSite(host), hunterText(ua, 200)
	if method == "" {
		return ""
	}
	if ua == "" {
		ua = "unknown"
	}
	route, params := hunterURI(target)
	row := hunterObservation{hunterItem{"type": "web", "method": method, "site": host, "route": route,
		"params": params, "user_agent": ua}, ip, now}
	if exactConfigRead(method, target) {
		row.item["_file_exact"] = true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pendingWeb == nil {
		h.pendingWeb = make(map[string]hunterObservation)
	}
	if len(h.pendingWeb) >= 8192 {
		h.saturated = now
		return ""
	}
	id := rand.Text()
	h.pendingWeb[id] = row
	return id
}

func (h *hunterState) linkWeb(line string, now time.Time) bool {
	fields := wafLogLink.FindStringSubmatch(line)
	if fields == nil {
		return false
	}
	h.mu.Lock()
	row, ok := h.pendingWeb[fields[1]]
	delete(h.pendingWeb, fields[1])
	h.mu.Unlock()
	if ok && now.Sub(row.at) <= 2*time.Minute {
		row.item["status"], _ = strconv.Atoi(fields[2])
		h.add(row.item, row.ip, row.at)
		return true
	}
	return false
}

func (h *hunterState) flushWeb(now time.Time) {
	h.mu.Lock()
	var expired []hunterObservation
	for id, row := range h.pendingWeb {
		if now.Sub(row.at) >= 30*time.Second {
			delete(h.pendingWeb, id)
			if notableWeb(row.item) {
				expired = append(expired, row)
			}
		}
	}
	h.mu.Unlock()
	for _, row := range expired {
		h.add(row.item, row.ip, row.at)
	}
}

var hunterCombined = regexp.MustCompile(` "[^"]*" "([^"]*)"(?: |$)`)
var hunterLogin = regexp.MustCompile(`\bsshd(?:-session)?\[\d+\]: Accepted (publickey|password|keyboard-interactive) for ([A-Za-z0-9_.-]+) from ([0-9A-Fa-f:.]+) port \d+`)
var hunterParam = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.$#=\[\](){}/:-]{0,119}$`)
var hunterRoutePart = regexp.MustCompile(`^[A-Za-z0-9._~${}()\[\]:;-]{1,56}$`)
var hunterPrivateText = regexp.MustCompile(`(?i)(?:[a-z0-9_.+-]+@[a-z0-9.-]+|\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b|[a-z0-9_-]{32,})`)
var hunterAddress = regexp.MustCompile(`(?i)[a-f0-9]*:[a-f0-9:.]+`)
var hunterDigits = regexp.MustCompile(`^\d+$`)

func hunterText(raw string, limit int) string {
	if len(raw) > limit {
		raw = raw[:limit]
	}
	raw = strings.Map(func(c rune) rune {
		if c < 32 || c > 126 {
			return ' '
		}
		return c
	}, raw)
	raw = hunterAddress.ReplaceAllStringFunc(raw, func(word string) string {
		if _, err := netip.ParseAddr(strings.TrimSuffix(word, ".")); err == nil {
			return "{redacted}"
		}
		return word
	})
	raw = hunterPrivateText.ReplaceAllString(raw, "{redacted}")
	return strings.TrimSpace(raw[:min(len(raw), limit)])
}

func hunterURI(target string) (string, []string) {
	route, query, _ := strings.Cut(target, "?")
	parts := strings.SplitN(strings.TrimPrefix(route, "/"), "/", 9)
	for i, part := range parts {
		part = decoded(part, false)
		switch {
		case !hunterRoutePart.MatchString(part) && part != "":
			part = "{redacted}"
		case hunterDigits.MatchString(part):
			part = "{id}"
		case i > 0 && (parts[i-1] == "reset" || parts[i-1] == "invite" || parts[i-1] == "token"):
			part = "{redacted}"
		}
		parts[i] = hunterText(part, 56)
	}
	path := "/" + strings.Join(parts, "/")
	if len(path) > 200 {
		path = "/{redacted}"
	}
	params := []string{}
	for pair := range strings.SplitSeq(query, "&") {
		name, _, _ := strings.Cut(pair, "=")
		name = decoded(name, true)
		if hunterParam.MatchString(name) && hunterPrivateText.FindString(name) == "" {
			params = append(params, name)
		}
		if len(params) >= 12 {
			break
		}
	}
	return path, params
}

func (h *hunterState) add(item hunterItem, ip netip.Addr, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ready.IsZero() {
		h.ready = now
	}
	if item["type"] == "web" {
		status, _ := item["status"].(int)
		if status >= 200 && status < 400 {
			if h.baseline == nil {
				h.baseline = make(map[hunterWebKey]time.Time)
			}
			site, _ := item["site"].(string)
			key := hunterWebKey{ip, site, item["route"].(string),
				strings.Join(item["params"].([]string), "\x00"), item["user_agent"].(string)}
			if _, exists := h.baseline[key]; exists || len(h.baseline) < 16384 {
				h.baseline[key] = now
			} else {
				h.saturated = now
			}
		}
		if !notableWeb(item) {
			return
		}
	}
	if item["type"] == "egress" {
		for _, row := range h.rows {
			if row.item["type"] == "egress" && row.item["process"] == item["process"] && row.item["port"] == item["port"] &&
				now.Sub(row.at) < 24*time.Hour {
				return
			}
		}
	}
	if h.visitors == nil {
		h.visitors = make(map[netip.Addr]hunterVisitor)
	}
	if ip.IsValid() {
		actor := h.visitors[ip]
		if actor.First.IsZero() {
			if len(h.visitors) >= 4096 {
				var oldest netip.Addr
				age := now
				for key, v := range h.visitors {
					if v.Last.Before(age) {
						oldest, age = key, v.Last
					}
				}
				delete(h.visitors, oldest)
			}
			actor.First = now
		}
		actor.Requests = min(actor.Requests+1, 1000000)
		actor.Last = now
		h.visitors[ip] = actor
	}
	if item["type"] == "web" {
		for i := 0; i < min(128, len(h.rows)); i++ {
			pos := (h.next + len(h.rows) - 1 - i) % len(h.rows)
			old := &h.rows[pos]
			if old.ip == ip && old.item["type"] == "web" && old.at.UTC().Truncate(24*time.Hour) == now.UTC().Truncate(24*time.Hour) &&
				old.item["site"] == item["site"] && old.item["route"] == item["route"] && old.item["status"] == item["status"] &&
				old.item["method"] == item["method"] && old.item["user_agent"] == item["user_agent"] &&
				strings.Join(old.item["params"].([]string), "\x00") == strings.Join(item["params"].([]string), "\x00") {
				count, _ := old.item["count"].(int)
				item["count"] = min(max(1, count)+1, 1000000)
				if old.item["_file_exact"] != true {
					delete(item, "_file_exact")
				}
				h.rows[pos] = hunterObservation{}
				break
			}
		}
	}
	h.rows[h.next] = hunterObservation{item, ip, now}
	h.next = (h.next + 1) % len(h.rows)
}

func (h *hunterState) log(kind logKind, line string, p profile) {
	now := time.Now()
	switch kind {
	case webLog:
		m := accessLine.FindStringSubmatch(line)
		if m == nil || !strings.HasPrefix(m[4], "/") || len(m[4]) > 4096 || wafMethod(m[3]) == "" {
			return
		}
		ip, err := netip.ParseAddr(m[1])
		ip = ip.Unmap()
		if err != nil || p.allows(ip, "in") {
			return
		}
		status, _ := strconv.Atoi(m[5])
		if status < 200 || status > 599 {
			return
		}
		ua := "unknown"
		if agent := hunterCombined.FindStringSubmatch(line); agent != nil {
			ua = hunterText(agent[1], 200)
		}
		site := "unrecorded"
		tokens := strings.Fields(line[:strings.IndexByte(line, '[')])
		if len(tokens) == 4 {
			site = hunterSite(tokens[0])
		}
		route, params := hunterURI(m[4])
		known, _ := inspectWAF(m[4], []string{ua}, "")
		item := hunterItem{"type": "web", "site": site, "method": m[3], "route": route, "status": status,
			"params": params, "user_agent": ua, "_known": known != ""}
		if exactConfigRead(m[3], m[4]) {
			item["_file_exact"] = true
		}
		h.add(item, ip, now)
	case authLog:
		m := hunterLogin.FindStringSubmatch(line)
		if m == nil {
			return
		}
		ip, err := netip.ParseAddr(m[3])
		ip = ip.Unmap()
		if err != nil || p.allows(ip, "in") {
			return
		}
		account := "user"
		if m[2] == "root" {
			account = "root"
		}
		seen, seenNetwork := h.loginSeen(ip, m[2], now)
		h.add(hunterItem{"type": "login", "result": "success", "account": account, "method": m[1],
			"seen_before": seen, "network_seen_before": seenNetwork}, ip, now)
	}
}

func hunterMatches(sig hunterSignature, route string, params []string, ua string) bool {
	switch sig.Field {
	case "route":
		return strings.Contains(route, sig.Literal)
	case "parameter_name":
		for _, name := range params {
			if strings.Contains(name, sig.Literal) {
				return true
			}
		}
	case "user_agent":
		return strings.Contains(ua, sig.Literal)
	}
	return false
}

func (h *hunterState) learned(p profile, uri, ua string, ip netip.Addr, now time.Time) bool {
	return h.learnedRequest(p, uri, "", ua, ip, now)
}

func (h *hunterState) learnedRequest(p profile, uri, method, ua string, ip netip.Addr, now time.Time) bool {
	if p.hunter == nil || p.hunter.BaselineVisitors <= 0 || len(p.hunter.Signatures) == 0 || p.allows(ip, "in") {
		return false
	}
	route, params := hunterURI(uri)
	ua = hunterText(ua, 200)
	h.mu.Lock()
	defer h.mu.Unlock()
	if p.hunterEpoch < h.behaviorEpoch {
		return false
	}
	if h.behaviorEpoch != p.hunterEpoch {
		clear(h.behavior)
		h.behaviorEpoch = p.hunterEpoch
	}
	enforcing := p.hunter.Enforce && p.mode == "enforce" && p.wafMode == "enforce"
	tracking := enforcing && p.hunter.Conditions != nil && wafMethod(method) != "" && now.Before(p.wafUntil)
	if tracking && h.behaviorDenied(p.hunter, ip, now) {
		return true
	}
	if h.feedback == nil {
		h.feedback = make(map[hunterFeedback]time.Time)
	}
	for _, sig := range p.hunter.Signatures {
		if !hunterMatches(sig, route, params, ua) {
			continue
		}
		if condition, ok := p.hunter.Conditions[sig.ID]; ok {
			if wafMethod(method) != condition.Method || (condition.Parameter != "" && !slices.Contains(params, condition.Parameter)) {
				continue
			}
		} else if p.hunter.Conditions != nil && sig.Field == "user_agent" {
			continue
		}
		if !h.signatureEligible(p.hunter, sig, now) {
			continue
		}
		if len(h.feedback) < 200 {
			h.feedback[hunterFeedback{sig.ID, fmt.Sprintf("%x", sha256.Sum256([]byte(ip.String()))), false}] = now
		}
		if enforcing {
			if tracking {
				h.recordDenial(ip, sig.ID, now)
			}
			return true
		}
	}
	return false
}

func (h *hunterState) signatureEligible(policy *hunterPolicy, sig hunterSignature, now time.Time) bool {
	routine := make(map[netip.Addr]bool)
	successes := make(map[netip.Addr]bool)
	refusal := hunterFeedback{sig.ID, "", true}
	if !h.feedback[refusal].IsZero() {
		h.feedback[refusal] = now
		return false
	}
	for row, at := range h.baseline {
		if now.Sub(at) > 24*time.Hour {
			continue
		}
		if len(successes) < policy.BaselineVisitors {
			successes[row.IP] = true
		}
		if hunterMatches(sig, row.Route, strings.Split(row.Params, "\x00"), row.UA) {
			routine[row.IP] = true
			if len(routine) >= policy.BaselineVisitors {
				if h.feedback == nil {
					h.feedback = make(map[hunterFeedback]time.Time)
				}
				h.feedback[refusal] = now
				return false
			}
		}
	}
	return len(successes) >= policy.BaselineVisitors && now.Sub(h.saturated) > 24*time.Hour &&
		!h.ready.IsZero() && now.Sub(h.ready) >= time.Duration(max(policy.DigestSeconds, policy.LearningSeconds))*time.Second
}

func (h *hunterState) behaviorDenied(policy *hunterPolicy, ip netip.Addr, now time.Time) bool {
	entry := h.behavior[ip]
	if !now.Before(entry.until) {
		return false
	}
	for index, hit := range entry.hits[:entry.count] {
		if slices.ContainsFunc(entry.hits[:index], func(previous hunterDenial) bool { return previous.id == hit.id }) {
			continue
		}
		i := slices.IndexFunc(policy.Signatures, func(sig hunterSignature) bool { return sig.ID == hit.id })
		if i < 0 || !h.signatureEligible(policy, policy.Signatures[i], now) {
			delete(h.behavior, ip)
			return false
		}
	}
	return true
}

func (h *hunterState) recordDenial(ip netip.Addr, id string, now time.Time) {
	entry := h.behavior[ip]
	if !entry.until.IsZero() {
		entry = hunterBehavior{}
	}
	if entry.count == 0 && len(h.behavior) >= 512 {
		for peer, old := range h.behavior {
			if !now.Before(old.until) && !now.Before(old.hits[old.count-1].at.Add(time.Minute)) {
				delete(h.behavior, peer)
			}
		}
		if len(h.behavior) >= 512 {
			return
		}
	}
	for entry.count > 0 && !now.Before(entry.hits[0].at.Add(time.Minute)) {
		copy(entry.hits[:], entry.hits[1:])
		entry.count--
	}
	entry.hits[entry.count] = hunterDenial{id, now}
	entry.count++
	if entry.count == 3 {
		if entry.hits[0].id != id || entry.hits[1].id != id {
			entry.until = now.Add(15 * time.Minute)
		} else {
			copy(entry.hits[:], entry.hits[1:])
			entry.count--
		}
	}
	if h.behavior == nil {
		h.behavior = make(map[netip.Addr]hunterBehavior)
	}
	h.behavior[ip] = entry
}

func (h *hunterState) pendingFeedback() []hunterFeedback {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []hunterFeedback
	for row := range h.feedback {
		if row.Refused && !h.sent[row] {
			out = append(out, row)
		}
		if len(out) == 16 {
			return out
		}
	}
	for row := range h.feedback {
		if !row.Refused {
			out = append(out, row)
		}
		if len(out) == 16 {
			return out
		}
	}
	return out
}

func (h *hunterState) acknowledge(rows []hunterFeedback) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sent == nil {
		h.sent = make(map[hunterFeedback]bool)
	}
	for _, row := range rows {
		if row.Refused {
			h.sent[row] = true
		} else {
			delete(h.feedback, row)
		}
	}
}

func hunterGroupKey(row hunterObservation) string {
	switch row.item["type"] {
	case "web":
		values := []any{row.item["site"], row.item["route"], row.item["method"], row.item["status"], row.item["params"], row.item["user_agent"]}
		key, _ := json.Marshal(values)
		return "web/" + string(key)
	case "login":
		return fmt.Sprint("login/", row.ip, "/", row.item["account"], "/", row.item["result"], "/", row.item["method"])
	default:
		return fmt.Sprint(row.item["type"], "/", row.ip, "/", row.item["path"], "/", row.item["port"], "/", row.item["process"])
	}
}

func (h *hunterState) investigation(p profile, now time.Time) []byte {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	h.flushWeb(now)
	h.mu.Lock()
	defer h.mu.Unlock()
	config := p.hunter
	if p.mode == "off" || config == nil || len(h.pending) >= 8 || now.Sub(h.lastSubmit) < time.Duration(config.DigestSeconds)*time.Second {
		return nil
	}
	if h.reviewed == nil {
		h.reviewed = make(map[string]time.Time)
	}
	interval := time.Duration(config.DigestSeconds) * time.Second
	ids := make(map[netip.Addr]string)
	actors := make(map[string]hunterItem)
	items := make([]hunterItem, 0, config.MaxItems)
	groups := make(map[string]hunterItem)
	exact := make(map[int]bool)
	groupIndex := make(map[string]int)
	type visitorSite struct {
		ip   netip.Addr
		site string
	}
	routines := make(map[visitorSite]map[string]bool)
	for row, at := range h.baseline {
		if row.Params == "" && now.Sub(at) <= 24*time.Hour {
			key := visitorSite{row.IP, row.Site}
			if routines[key] == nil {
				routines[key] = make(map[string]bool)
			}
			routines[key][row.Route] = true
		}
	}
	recent := false
	order := make([]hunterObservation, 0, len(h.rows))
	history := make([]hunterObservation, 0, len(h.rows))
	for i := range h.rows {
		row := h.rows[(h.next+len(h.rows)-1-i)%len(h.rows)]
		if row.item == nil || now.Sub(row.at) > hunterHistory {
			continue
		}
		if now.Sub(row.at) <= interval {
			order = append(order, row)
		} else {
			history = append(history, row)
		}
	}
	newWindow := min(len(order), max(1, config.MaxItems*3/4))
	recentPeers := make(map[netip.Addr]bool)
	for _, row := range order[:newWindow] {
		recentPeers[row.ip] = true
	}
	candidates := append([]hunterObservation(nil), order[:newWindow]...)
	for _, row := range history {
		if row.ip.IsValid() && recentPeers[row.ip] {
			candidates = append(candidates, row)
		}
	}
	candidates = append(candidates, order[newWindow:]...)
	for _, row := range history {
		if !row.ip.IsValid() || !recentPeers[row.ip] {
			candidates = append(candidates, row)
		}
	}
	queued := make(map[string]bool)
	for _, delivery := range h.pending {
		for key := range delivery.Keys {
			queued[key] = true
		}
	}
	itemKeys := make([]string, 0, config.MaxItems)
	newKeys := make(map[string]time.Time)
	stamps := make(map[string]time.Time)
	fresh := func(row hunterObservation, key string) bool {
		if !row.at.After(h.aged[key]) {
			return false
		}
		stamp := h.reviewed[key]
		return stamp.IsZero() || row.at.After(stamp) && (now.Sub(stamp) > 6*time.Hour || h.visitors[row.ip].First.After(stamp))
	}
	type candidate struct {
		row  hunterObservation
		key  string
		rank int
	}
	ranked := make([]candidate, 0, len(candidates))
	for _, row := range candidates {
		if row.item["_known"] == true {
			continue
		}
		key := hunterGroupKey(row)
		if queued[key] {
			continue
		}
		rank := 2
		if fresh(row, key) {
			newKeys[key] = row.at
			rank = 0
			if row.item["type"] == "web" {
				rank = 1
			}
		}
		if row.at.After(stamps[key]) {
			stamps[key] = row.at
		}
		ranked = append(ranked, candidate{row, key, rank})
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if a, b := ranked[i], ranked[j]; a.rank != b.rank {
			return a.rank < b.rank
		} else if a.rank < 2 && a.key != b.key {
			return stamps[a.key].Before(stamps[b.key])
		}
		return false
	})
	for _, entry := range ranked {
		row, key := entry.row, entry.key
		kind := row.item["type"]
		group := groups[key]
		if group == nil {
			if len(items) >= config.MaxItems {
				continue
			}
			if !newKeys[key].IsZero() {
				recent = true
			}
			group = make(hunterItem)
			for field, value := range row.item {
				if text, ok := value.(string); ok && len(text) > 200 {
					value = strings.TrimSpace(text[:200])
				}
				if !strings.HasPrefix(field, "_") {
					group[field] = value
				}
			}
			group["id"] = fmt.Sprintf("i%d", len(items)+1)
			if kind == "web" {
				group["count"], group["routine_routes_hit"] = 0, 0
				group["history_days"] = int(max(0, now.Sub(row.at)/(24*time.Hour)))
			}
			groups[key] = group
			groupIndex[key] = len(items)
			if row.item["_file_exact"] == true {
				exact[len(items)] = true
			}
			items = append(items, group)
			itemKeys = append(itemKeys, key)
		}
		if row.ip.IsValid() {
			actor := ids[row.ip]
			if actor == "" && len(actors) < config.MaxItems {
				actor = fmt.Sprintf("a%d", len(actors)+1)
				ids[row.ip] = actor
				info := h.visitors[row.ip]
				actors[actor] = hunterItem{"first_seen_days": int(min(7, max(0, now.Sub(info.First)/(24*time.Hour)))), "requests": info.Requests}
			}
			if actor != "" && kind == "web" {
				values, _ := group["actors"].([]string)
				present := false
				for _, old := range values {
					present = present || old == actor
				}
				if !present && len(values) < 16 {
					group["actors"] = append(values, actor)
				}
			} else if actor != "" {
				group["actor"] = actor
			}
		}
		if kind == "web" {
			if row.item["_file_exact"] != true {
				delete(exact, groupIndex[key])
			}
			count, _ := row.item["count"].(int)
			group["count"] = group["count"].(int) + max(count, 1)
			site, _ := row.item["site"].(string)
			group["routine_routes_hit"] = max(group["routine_routes_hit"].(int), len(routines[visitorSite{row.ip, site}]))
			group["history_days"] = max(group["history_days"].(int), int(now.Sub(row.at)/(24*time.Hour)))
		}
	}
	if !recent {
		return nil
	}
	digest := hunterItem{"server_role": p.role, "window_seconds": config.DigestSeconds, "items": items, "actors": actors}
	if config.LearningSeconds > 0 {
		digest["learning"] = h.ready.IsZero() || now.Sub(h.ready) < time.Duration(config.LearningSeconds)*time.Second
	}
	if len(h.siteRoots) != 0 && len(exact) != 0 {
		enrollment := h.enrollment
		h.mu.Unlock()
		items = boundedFileChecks(items, exact, h.siteRoots)
		h.mu.Lock()
		if h.enrollment != enrollment {
			return nil
		}
	}
	for len(items) > 0 {
		used := make(map[string]hunterItem)
		keys := make(map[string]time.Time, len(items))
		newIncluded := false
		for i, item := range items {
			key := itemKeys[i]
			keys[key] = stamps[key]
			newIncluded = newIncluded || !newKeys[key].IsZero()
			if alias, ok := item["actor"].(string); ok {
				used[alias] = actors[alias]
			}
			if aliases, ok := item["actors"].([]string); ok {
				for _, alias := range aliases {
					used[alias] = actors[alias]
				}
			}
		}
		if !newIncluded {
			return nil
		}
		digest["actors"] = used
		digest["items"] = items
		data, err := json.Marshal(digest)
		if err == nil && len(data) <= config.MaxBytes {
			actorIPs := make(map[string]string, len(ids))
			for ip, alias := range ids {
				if used[alias] != nil {
					actorIPs[alias] = ip.String()
				}
			}
			digest["actor_ips"] = actorIPs
			data, err = json.Marshal(digest)
			if err != nil {
				return nil
			}
			h.lastSubmit = now
			h.pending = append(h.pending, hunterDelivery{ID: rand.Text(), Body: data, Keys: keys, Created: now})
			return data
		}
		items = items[:len(items)-1]
	}
	return nil
}

func scanHunterFiles(scan context.Context, roots []string, h *hunterState, previous map[string]time.Time, now time.Time) map[string]time.Time {
	next := make(map[string]time.Time)
	walkWeb(scan, roots, maxWalkEntries, func(root string, dir *os.Root, name, rel string) bool {
		switch strings.ToLower(filepath.Ext(name)) {
		case ".php", ".phtml", ".cgi", ".pl", ".py", ".jsp", ".aspx", ".js":
		default:
			return true
		}
		info, err := dir.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return true
		}
		key := filepath.Join(root, rel)
		modified := fileChanged(info)
		next[key] = modified
		old, existed := previous[key]
		if previous != nil && now.Sub(modified) < 10*time.Minute && !modified.Equal(old) {
			change := "created"
			if existed {
				change = "modified"
			}
			route, _ := hunterURI("/" + filepath.ToSlash(rel))
			h.add(hunterItem{"type": "file", "path": strings.TrimPrefix(route, "/"), "change": change, "count": 1}, netip.Addr{}, now)
		}
		return true
	})
	if scan.Err() != nil {
		for path, modified := range previous {
			if _, ok := next[path]; !ok {
				next[path] = modified
			}
		}
	}
	return next
}

func watchHunterFiles(ctx context.Context, roots []string, current func() profile, h *hunterState) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var previous map[string]time.Time
	for {
		p := current()
		if p.mode != "off" && p.hunter != nil {
			previous = scanHunterFiles(ctx, roots, h, previous, time.Now())
		} else {
			previous = nil
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
