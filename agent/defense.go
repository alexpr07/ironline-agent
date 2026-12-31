package main

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type defenseEvent struct {
	IP      netip.Addr     `json:"ip"`
	Kind    string         `json:"kind"`
	Count   int            `json:"count"`
	Port    uint16         `json:"port,omitempty"`
	Comm    string         `json:"comm,omitempty"`
	UID     uint32         `json:"uid,omitempty"`
	Source  string         `json:"source,omitempty"`
	Signal  string         `json:"signal,omitempty"`
	Blocked bool           `json:"blocked,omitempty"`
	WAF     *wafEvidence   `json:"waf,omitempty"`
	WAFMore []*wafEvidence `json:"waf_more,omitempty"`
}

func (e defenseEvent) direction() string {
	switch e.Kind {
	case "process-egress", "db-unexpected-egress":
		return "out"
	case "mail-spam-burst":
		if e.Port != 0 {
			return "out"
		}
	default:
	}
	return "in"
}

type profile struct {
	mode, role    string
	decoys        bool
	local         []netip.Prefix
	rules         []networkRule
	controls      []netip.Addr
	wafMode       string
	wafExclusions []string
	wafUntil      time.Time
	malware       string
	malwareHashes map[string]struct{}
	malwareSafe   map[string]struct{}
	hunter        *hunterPolicy
	advisor       *advisorPolicy
	hunterEpoch   uint64
	hunterBlocked map[netip.Addr]bool
	subnets       []netip.Prefix
}

// A CDN hides the visitor from nftables, so the WAF applies inbound denies to the visitor address.
func (p profile) denies(ip netip.Addr) bool {
	if p.mode != "enforce" || p.wafMode != "enforce" || p.allows(ip, "in") {
		return false
	}
	for _, rule := range p.rules {
		if rule.Action == "deny" && rule.Direction != "out" && rule.Prefix.Contains(ip) {
			return true
		}
	}
	return p.hunterBlocked[ip] || inPrefixes(ip, p.subnets)
}

func (p profile) allows(ip netip.Addr, direction string) bool {
	if !public(ip) || inPrefixes(ip, p.local) {
		return true
	}
	for _, control := range p.controls {
		if ip == control.Unmap() {
			return true
		}
	}
	for _, rule := range p.rules {
		if rule.Action == "allow" && (rule.Direction == direction || rule.Direction == "both") && rule.Prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (p profile) accepts(e defenseEvent) bool {
	if p.mode == "off" || p.allows(e.IP, e.direction()) {
		return false
	}
	switch e.Kind {
	case "db-port-probe", "db-unexpected-egress":
		return p.role == "database"
	case "decoy-port":
		return p.decoys
	case "waf-attack":
		return p.wafMode != "off" && p.wafMode != "" && (!e.Blocked || p.wafMode == "enforce") && time.Now().Before(p.wafUntil)
	}
	return true
}

func dbSighting(p profile, packet sample) (sighting, bool) {
	e := defenseEvent{IP: packet.ip, Count: 1, Port: packet.port}
	if packet.direction == "out" {
		if !packet.tcp && (packet.port == 53 || packet.port == 123) {
			return sighting{}, false
		}
		e.Kind = "db-unexpected-egress"
	} else {
		switch packet.port {
		case 3306, 5432, 6379, 27017:
			e.Kind = "db-port-probe"
		}
		if !packet.tcp {
			return sighting{}, false
		}
	}
	return sighting{event: e, fast: true}, e.Kind != "" && e.Port != 0 && p.accepts(e)
}

type burstKey struct {
	ip           netip.Addr
	kind, signal string
	blocked      bool
}

type burst struct {
	start time.Time
	count int
	paths map[[32]byte]bool
}

type defenseTracker map[burstKey]*burst

func (t defenseTracker) observe(s sighting, now time.Time) (defenseEvent, bool, bool) {
	threshold := 1
	duration := 10 * time.Second
	switch s.event.Kind {
	case "ssh-bruteforce":
		threshold, s.fast = 8, true
	case "db-bruteforce":
		threshold, s.fast = 5, true
	case "web-probe":
		threshold = 12
		if s.event.Signal == "sensitive" {
			threshold = 4
		}
	case "mail-spam-burst":
		duration = 15 * time.Second
		switch s.event.Signal {
		case "auth":
			threshold, s.fast = 8, true
		case "reject":
			threshold, s.fast = 20, true
		case "burst":
			threshold, s.fast = 25, true
		case "bounce":
			threshold, s.fast = 20, false
		case "service":
			threshold, s.fast = 1, true
		}
	}
	key := burstKey{s.event.IP, s.event.Kind, s.event.Signal, s.event.Blocked}
	window := t[key]
	if window == nil || now.Sub(window.start) >= duration {
		if window == nil && len(t) >= 1024 {
			for key, entry := range t {
				if now.Sub(entry.start) >= 15*time.Second {
					delete(t, key)
				}
			}
			if len(t) >= 1024 {
				return defenseEvent{}, false, false
			}
		}
		window = &burst{start: now}
		t[key] = window
	}
	if window.count >= threshold {
		return defenseEvent{}, false, false
	}
	if s.event.Kind == "web-probe" {
		if window.paths == nil {
			window.paths = make(map[[32]byte]bool)
		}
		if window.paths[s.path] {
			return defenseEvent{}, false, false
		}
		window.paths[s.path] = true
	}
	window.count++
	s.event.Count = window.count
	return s.event, s.fast, window.count == threshold
}

type fastJob struct {
	event defenseEvent
	at    time.Time
}

type localBlock struct {
	event   defenseEvent
	expires time.Time
}

type defenseGuard struct {
	sync.Mutex
	state firewallState
	view  atomic.Value
	lease time.Time
}

func newGuard(cfg config) *defenseGuard {
	guard := &defenseGuard{state: firewallState{mode: "off"}}
	guard.view.Store(profile{mode: "off", local: cfg.allow})
	return guard
}

func (g *defenseGuard) current() profile { return g.view.Load().(profile) }

func leaseDuration(policy remotePolicy) time.Duration {
	seconds := policy.PollAfter
	if seconds < 10 || seconds > 120 {
		seconds = 10
	}
	return time.Duration(seconds*2+5) * time.Second
}

func (g *defenseGuard) sync(ctx context.Context, fw nft, cfg config, policy remotePolicy, controls []netip.Addr, started time.Time) error {
	g.Lock()
	defer g.Unlock()
	if err := g.state.apply(ctx, fw, cfg, policy, controls, time.Since(started)); err != nil {
		g.lease = time.Time{}
		return err
	}
	previous := g.current()
	next := policyProfile(g.state.mode, cfg, policy, controls, started.Add(leaseDuration(policy)))
	next.hunterEpoch = hunterPolicyEpoch(previous, next, started)
	g.view.Store(next)
	if g.state.mode == "enforce" {
		g.lease = started.Add(leaseDuration(policy))
	}
	return nil
}

func hunterPolicyEpoch(a, b profile, now time.Time) uint64 {
	if !now.Before(a.wafUntil) || a.mode != b.mode || a.wafMode != b.wafMode ||
		!reflect.DeepEqual(a.hunter, b.hunter) || !reflect.DeepEqual(a.wafExclusions, b.wafExclusions) ||
		!reflect.DeepEqual(a.local, b.local) || !reflect.DeepEqual(a.rules, b.rules) || !reflect.DeepEqual(a.controls, b.controls) {
		return a.hunterEpoch + 1
	}
	return a.hunterEpoch
}

func policyProfile(mode string, cfg config, policy remotePolicy, controls []netip.Addr, until time.Time) profile {
	p := profile{mode: mode, role: policy.Role, decoys: policy.Decoys && mode != "off", local: cfg.allow,
		rules: policy.Rules, controls: controls, wafMode: policy.WAFMode, wafExclusions: policy.WAFExclusions, wafUntil: until,
		malware: policy.Malware, malwareHashes: policy.MalwareHashes, malwareSafe: policy.MalwareSafe, hunter: policy.Hunter, advisor: policy.Advisor,
		hunterBlocked: make(map[netip.Addr]bool)}
	for _, rule := range subnetRules(policy, cfg.allow, controls) {
		p.subnets = append(p.subnets, rule.Prefix)
	}
	for _, raw := range policy.HunterBlocked {
		if ip, err := netip.ParseAddr(raw); err == nil && !cdnIP(ip) && !p.allows(ip, "in") {
			p.hunterBlocked[ip] = true
		}
	}
	return p
}

func (g *defenseGuard) fastBlock(ctx context.Context, fw nft, job fastJob) bool {
	deadline := job.at.Add(800 * time.Millisecond)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if !g.TryLock() {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for !g.TryLock() {
			select {
			case <-ctx.Done():
				return false
			case <-tick.C:
			}
		}
	}
	defer g.Unlock()
	now := time.Now()
	current := g.current()
	if ctx.Err() != nil || current.mode != "enforce" || g.state.mode != "enforce" ||
		!now.Before(g.lease) || !current.accepts(job.event) {
		return false
	}
	key := bucketKey{job.event.IP, job.event.direction()}
	if g.state.local == nil {
		g.state.local = make(map[bucketKey]localBlock)
	}
	for peer, entry := range g.state.local {
		if !now.Before(entry.expires) {
			delete(g.state.local, peer)
		}
	}
	if len(g.state.local) >= 48 || !g.state.local[key].expires.IsZero() {
		return false
	}
	if g.lease.Before(deadline) {
		var stop context.CancelFunc
		ctx, stop = context.WithDeadline(ctx, g.lease)
		defer stop()
	}
	if err := fw.addLocal(ctx, block{key.ip, key.direction, 900}); err != nil {
		return false
	}
	g.state.local[key] = localBlock{job.event, now.Add(15 * time.Minute)}
	return true
}

var decoyPorts = []uint16{2222, 2323}

func decoyPeer(remote net.IP, port uint16) (sighting, bool) {
	addr, ok := netip.AddrFromSlice(remote)
	ip := addr.Unmap()
	return sighting{event: defenseEvent{IP: ip, Kind: "decoy-port", Count: 1, Port: port}, fast: true}, ok && public(ip)
}

func listenDecoy(address string, port uint16, output chan<- sighting) (net.Listener, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			peer := conn.RemoteAddr().(*net.TCPAddr)
			conn.Close()
			if hit, ok := decoyPeer(peer.IP, port); ok {
				select {
				case output <- hit:
				default:
				}
			}
		}
	}()
	return listener, nil
}

func serveDecoys(ctx context.Context, guard *defenseGuard, output chan<- sighting) {
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	active := false
	var listeners []net.Listener
	closeAll := func() {
		for _, listener := range listeners {
			listener.Close()
		}
		listeners = nil
	}
	defer closeAll()
	for {
		on := guard.current().decoys
		if on != active {
			active = on
			if !on {
				closeAll()
			} else {
				for _, port := range decoyPorts {
					if listener, err := listenDecoy(":"+strconv.Itoa(int(port)), port, output); err == nil {
						listeners = append(listeners, listener)
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
