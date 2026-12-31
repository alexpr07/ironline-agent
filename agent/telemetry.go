package main

import (
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var excluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/16"),
}
var globalv6 = netip.MustParsePrefix("2000::/3")

func inPrefixes(ip netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func public(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && ip.Zone() == "" &&
		(ip.Is4() || globalv6.Contains(ip)) && !inPrefixes(ip, excluded)
}

type sample struct {
	ip        netip.Addr
	direction string
	port      uint16
	local     netip.AddrPort
	tcp       bool
}

func smtpPort(port uint16) bool { return port == 25 || port == 465 || port == 587 }

func smtpSighting(item sample) (sighting, bool) {
	return sighting{event: defenseEvent{IP: item.ip, Kind: "mail-spam-burst", Port: item.port, Signal: "burst"}},
		item.direction == "out" && item.tcp && smtpPort(item.port) && public(item.ip)
}

func parseSample(line string) (sample, bool) {
	const marker = "ironline:v1:"
	index := strings.Index(line, marker)
	if index < 0 {
		return sample{}, false
	}
	direction, fields, ok := strings.Cut(line[index+len(marker):], " ")
	if !ok || (direction != "in" && direction != "out") {
		return sample{}, false
	}
	key := "SRC="
	if direction == "out" {
		key = "DST="
	}
	var item sample
	var src netip.Addr
	var sport uint16
	item.direction = direction
	for _, field := range strings.Fields(fields) {
		if value, ok := strings.CutPrefix(field, key); ok {
			item.ip, _ = netip.ParseAddr(value)
			item.ip = item.ip.Unmap()
		}
		if direction == "out" {
			if value, ok := strings.CutPrefix(field, "SRC="); ok {
				src, _ = netip.ParseAddr(value)
			}
			if value, ok := strings.CutPrefix(field, "SPT="); ok {
				p, _ := strconv.ParseUint(value, 10, 16)
				sport = uint16(p)
			}
		}
		if field == "PROTO=TCP" {
			item.tcp = true
		}
		if value, ok := strings.CutPrefix(field, "DPT="); ok {
			port, _ := strconv.ParseUint(value, 10, 16)
			item.port = uint16(port)
		}
	}
	if src.IsValid() && sport != 0 {
		item.local = netip.AddrPortFrom(src.Unmap(), sport)
	}
	return item, true
}

type peer struct {
	IP        string `json:"ip"`
	Direction string `json:"direction"`
	Packets   int    `json:"packets"`
	Ports     int    `json:"ports"`
}

type report struct {
	ID                 string           `json:"id"`
	Mode               string           `json:"mode"`
	Inbound            int              `json:"inbound"`
	Outbound           int              `json:"outbound"`
	Omitted            int              `json:"omitted"`
	Peers              []peer           `json:"peers"`
	Events             []defenseEvent   `json:"events,omitempty"`
	WAFStatus          []wafLateStatus  `json:"waf_status,omitempty"`
	HunterFeedback     []hunterFeedback `json:"hunter_feedback,omitempty"`
	Listeners          *[]listeningPort `json:"listeners,omitempty"`
	ListenersTruncated bool             `json:"listeners_truncated,omitempty"`
	Malware            []fileFinding    `json:"malware_findings,omitempty"`
	Posture            *securityPosture `json:"posture,omitempty"`
	Health             *runtimeHealth   `json:"health,omitempty"`
	Integrity          []integrityEvent `json:"integrity,omitempty"`
	Audit              *auditReport     `json:"audit,omitempty"`
	FixResults         []fixResult      `json:"fix_results,omitempty"`
}

func exampleReport() report {
	uid := uint32(33)
	return report{
		ID: "00000000000000000000000000000000", Mode: "monitor", Inbound: 8,
		Peers:     []peer{{IP: "198.51.100.42", Direction: "in", Packets: 8, Ports: 1}},
		Events:    []defenseEvent{{IP: netip.MustParseAddr("198.51.100.42"), Kind: "waf-attack", Count: 1, Signal: "traversal"}},
		Listeners: &[]listeningPort{{Proto: "tcp", Port: 443, Comm: "nginx", UID: &uid}},
		Malware:   []fileFinding{{"malware-file", strings.Repeat("0", 64), "php-request-exec", "site/example.php", false}},
		Posture:   &securityPosture{"ubuntu 24.04", nil, []string{}, []cmsFinding{}, 1780000000},
	}
}

type bucketKey struct {
	ip        netip.Addr
	direction string
}
type tally struct {
	packets int
	ports   []uint16
}
type bucket struct {
	inbound, outbound, omitted int
	peers                      map[bucketKey]*tally
}

func newBucket() *bucket { return &bucket{peers: make(map[bucketKey]*tally)} }

func (b *bucket) add(item sample, allow []netip.Prefix) {
	count := &b.inbound
	if item.direction == "out" {
		count = &b.outbound
	}
	if *count == 5000 {
		return
	}
	*count++
	if !public(item.ip) || item.port == 0 || inPrefixes(item.ip, allow) {
		b.omitted++
		return
	}
	key := bucketKey{item.ip, item.direction}
	t, ok := b.peers[key]
	if !ok {
		if len(b.peers) >= 1024 {
			b.omitted++
			return
		}
		t = &tally{}
		b.peers[key] = t
	}
	t.packets++
	if len(t.ports) < 64 && !slices.Contains(t.ports, item.port) {
		t.ports = append(t.ports, item.port)
	}
}

func (b *bucket) report(mode string) report {
	var nonce [16]byte
	rand.Read(nonce[:])
	data := report{ID: hex.EncodeToString(nonce[:]), Mode: mode, Inbound: b.inbound, Outbound: b.outbound,
		Omitted: b.omitted, Peers: make([]peer, 0, len(b.peers))}
	for item, tally := range b.peers {
		data.Peers = append(data.Peers, peer{item.ip.String(), item.direction, tally.packets, len(tally.ports)})
	}
	score := func(p peer) int {
		if p.Direction == "in" {
			if p.Ports == 1 && p.Packets >= 300 {
				return p.Packets
			}
			return p.Ports * 10
		}
		return min(p.Ports*10, p.Packets)
	}
	slices.SortFunc(data.Peers, func(a, b peer) int { return score(b) - score(a) })
	if len(data.Peers) > 64 {
		for _, item := range data.Peers[64:] {
			data.Omitted += item.Packets
		}
		data.Peers = data.Peers[:64]
	}
	return data
}
