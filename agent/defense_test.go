package main

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogSignalsAndThresholds(t *testing.T) {
	tests := []struct {
		kind           logKind
		line, rule, ip string
	}{
		{authLog, "Jul 1 host sshd[12]: Failed password for invalid user private-name from 8.8.8.8 port 41234 ssh2", "ssh-bruteforce", "8.8.8.8"},
		{authLog, "Jul 1 host sshd-session[12]: Invalid user private-name from 2606:4700::1234 port 41234", "ssh-bruteforce", "2606:4700::1234"},
		{webLog, `8.8.8.8 - private-name [01/Jul/2026:12:00:00 +0000] "GET /.env?secret=value HTTP/1.1" 403 0`, "web-probe", "8.8.8.8"},
		{mysqlLog, "[Warning] Access denied for user 'private-name'@'8.8.8.8' (using password: YES)", "db-bruteforce", "8.8.8.8"},
		{postgresLog, `2026-07-01 [1402] private-name db 8.8.8.8(42042) FATAL: password authentication failed for user "private-name"`, "db-bruteforce", "8.8.8.8"},
	}
	for _, item := range tests {
		hit, ok := logSighting(item.kind, item.line)
		body, _ := json.Marshal(hit.event)
		if !ok || hit.event.IP.String() != item.ip || hit.event.Kind != item.rule ||
			strings.Contains(string(body), "private-name") || strings.Contains(string(body), "secret") {
			t.Fatalf("unexpected sanitized observation: %s", body)
		}
	}
	if _, ok := logSighting(authLog, strings.Replace(tests[0].line, "8.8.8.8", "127.0.0.1", 1)); ok {
		t.Fatal("loopback auth failure should not qualify")
	}
	if _, ok := logSighting(postgresLog, `2026-07-01 [1402] FATAL: password authentication failed for user "private-name"`); ok {
		t.Fatal("Postgres failure without a peer should not qualify")
	}
	now := time.Now()
	tracker := make(defenseTracker)
	ssh, _ := logSighting(authLog, tests[0].line)
	for i := 1; i <= 8; i++ {
		event, fast, report := tracker.observe(ssh, now)
		if report != (i == 8) || report && (!fast || event.Count != 8) {
			t.Fatalf("wrong SSH firing point: %d", i)
		}
	}
	if _, _, report := tracker.observe(ssh, now.Add(11*time.Second)); report {
		t.Fatal("new window should not inherit old counts")
	}
	web, _ := logSighting(webLog, tests[2].line)
	for i := 0; i < 15; i++ {
		if _, _, report := tracker.observe(web, now); report {
			t.Fatal("repeated path should not be counted as adaptive probing")
		}
	}
	for i := 1; i <= 3; i++ {
		web.path = [32]byte{byte(i)}
		_, fast, report := tracker.observe(web, now)
		if report != (i == 3) || fast {
			t.Fatal("wrong web reporting point or fast-path promotion")
		}
	}
}

func TestLogCursorRotationAndBounds(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "access.log")
	cursor := logCursor{}
	var lines []string
	read := func(initial, enabled bool) {
		cursor.read(path, initial, enabled, make([]byte, 8192), func(line string) { lines = append(lines, line) })
	}
	write := func(text string, flags int) {
		t.Helper()
		f, err := os.OpenFile(path, flags|os.O_WRONLY|os.O_CREATE, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	read(true, true)
	write("historical\n", os.O_TRUNC)
	read(true, true)
	write("ignored-off\n", os.O_APPEND)
	read(false, false)
	write("fresh", os.O_APPEND)
	read(false, true)
	write(" line\n"+strings.Repeat("x", 4097)+"\nnext\n", os.O_APPEND)
	read(false, true)
	if err := os.Rename(path, filepath.Join(root, "old.log")); err != nil {
		t.Fatal(err)
	}
	write("rotated\n", os.O_TRUNC)
	read(false, true)
	if actual := strings.Join(lines, "|"); actual != "fresh line|next|rotated" {
		t.Fatalf("unexpected tailed lines: %q", actual)
	}
}

func TestProcAttributionAndDatabaseRole(t *testing.T) {
	packet, ok := parseSample("ironline:v1:out IN= OUT=eth0 SRC=10.0.0.2 DST=8.8.8.8 PROTO=TCP SPT=40000 DPT=8443")
	tuple, candidate := procCandidate(packet)
	if !ok || !candidate || tuple.local.String() != "10.0.0.2:40000" {
		t.Fatalf("failed to extract TCP tuple: %+v", packet)
	}
	root := t.TempDir()
	for _, dir := range []string{"net", "42/fd"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for path, data := range map[string]string{
		"net/tcp": "0: 0200000A:9C40 08080808:20FB 02 0:0 00:0 0 33 0 12345\n",
		"42/comm": "bash\n", "42/status": "Name:\tbash\nUid:\t33\t33\t33\t33\n",
		"42/fd/3": "",
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	matches := map[string]socketMatch{}
	findSockets(filepath.Join(root, "net/tcp"), map[socketTuple]bool{tuple: true}, matches)
	if matches["12345"].uid != 33 || matches["12345"].tuple != tuple {
		t.Fatal("TCP table ownership mismatch")
	}
	ip6, valid := procEndpoint("00470626000000000000000034120000:20FB")
	if !valid || ip6.String() != "[2606:4700::1234]:8443" {
		t.Fatalf("wrong tcp6 byte order: %s", ip6)
	}
	readlink := func(path string) (string, error) {
		if path == filepath.Join(root, "42", "fd", "3") {
			return "socket:[12345]", nil
		}
		return "", os.ErrNotExist
	}
	hits := attribute(root, map[socketTuple]bool{tuple: true}, map[uint32]bool{33: true}, readlink)
	if len(hits) != 1 || hits[0].event.Comm != "bash" || hits[0].event.UID != 33 || !hits[0].fast {
		t.Fatalf("unexpected findings: %+v", hits)
	}
	if len(attribute(root, map[socketTuple]bool{tuple: true}, map[uint32]bool{34: true}, readlink)) != 0 {
		t.Fatal("unrelated UID attributed")
	}
	mail := socketTuple{tuple.local, netip.AddrPortFrom(tuple.remote.Addr(), 587)}
	if err := os.WriteFile(filepath.Join(root, "net/tcp"),
		[]byte("0: 0200000A:9C40 08080808:024B 02 0:0 00:0 0 33 0 12345\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mailHits := attribute(root, map[socketTuple]bool{mail: true}, nil, readlink, map[uint32]bool{33: true})
	if len(mailHits) != 1 || mailHits[0].event.Kind != "mail-spam-burst" || mailHits[0].event.Signal != "service" || !mailHits[0].fast {
		t.Fatalf("web-service SMTP attribution failed: %+v", mailHits)
	}
	in, _ := parseSample("ironline:v1:in SRC=8.8.8.8 PROTO=TCP DPT=5432")
	p := profile{mode: "monitor", role: "database"}
	for _, item := range []struct {
		sample sample
		rule   string
	}{{in, "db-port-probe"}, {packet, "db-unexpected-egress"}} {
		hit, ok := dbSighting(p, item.sample)
		if !ok || !hit.fast || hit.event.Kind != item.rule {
			t.Fatalf("expected %s", item.rule)
		}
	}
	if _, ok := dbSighting(profile{mode: "monitor", role: "general"}, in); ok {
		t.Fatal("database role leaked into General")
	}
	p.controls = []netip.Addr{in.ip}
	if _, ok := dbSighting(p, packet); ok {
		t.Fatal("control-plane IP must be exempt")
	}
}

func TestFastPathLeaseAllowAndRefresh(t *testing.T) {
	var calls []string
	fw := nft{func(ctx context.Context, body string, args ...string) error {
		calls = append(calls, body)
		return ctx.Err()
	}}
	cfg := config{allow: []netip.Prefix{netip.MustParsePrefix("8.8.4.4/32")}}
	guard := newGuard(cfg)
	ctx := context.Background()
	now := time.Now()
	ip := netip.MustParseAddr("8.8.8.8")
	job := fastJob{defenseEvent{IP: ip, Kind: "decoy-port", Port: 2222, Count: 1}, now}
	if guard.fastBlock(ctx, fw, job) {
		t.Fatal("Off allowed a fast-path drop")
	}
	policy := remotePolicy{Mode: "monitor", Role: "database", Decoys: true}
	if err := guard.sync(ctx, fw, cfg, policy, nil, now); err != nil || guard.fastBlock(ctx, fw, job) {
		t.Fatal("Monitor allowed a fast-path drop")
	}
	policy.Mode = "enforce"
	if err := guard.sync(ctx, fw, cfg, policy, nil, now); err != nil || !guard.fastBlock(ctx, fw, job) {
		t.Fatal("Enforce did not run fast path")
	}
	if !strings.Contains(calls[len(calls)-1], "in4 { 8.8.8.8 timeout 900s }") {
		t.Fatalf("wrong fast-path nft command: %v", calls[len(calls)-1])
	}
	if time.Since(now) >= time.Second {
		t.Fatal("fast path exceeded one second with mocked nft")
	}
	if err := guard.sync(ctx, fw, cfg, policy, nil, now); err != nil ||
		!strings.Contains(calls[len(calls)-1], "in4 { 8.8.8.8 timeout ") {
		t.Fatal("cloud refresh removed earlier local block")
	}
	policy.Rules = []networkRule{{Prefix: netip.PrefixFrom(ip, 32), Action: "allow", Direction: "in"}}
	if err := guard.sync(ctx, fw, cfg, policy, nil, now); err != nil ||
		strings.Contains(calls[len(calls)-1], "8.8.8.8") || guard.fastBlock(ctx, fw, job) {
		t.Fatal("directional custom allow did not clear local block")
	}
	job.event.IP = netip.MustParseAddr("8.8.4.4")
	if guard.fastBlock(ctx, fw, job) {
		t.Fatal("IRONLINE_ALLOW bypassed")
	}
	guard.lease = now.Add(-time.Second)
	job.event.IP = netip.MustParseAddr("9.9.9.9")
	if guard.fastBlock(ctx, fw, job) {
		t.Fatal("expired lease allowed a fast-path drop")
	}
}

func TestDecoyListenerDoesNotDisplaceExistingService(t *testing.T) {
	hits := make(chan sighting, 1)
	listener, err := listenDecoy("127.0.0.1:0", 2222, hits)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if other, err := listenDecoy(listener.Addr().String(), 2222, hits); err == nil {
		other.Close()
		t.Fatal("decoy bound an occupied address")
	}
	conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := conn.Read(make([]byte, 16)); n != 0 || err == nil {
		t.Fatal("listener must close without reading or serving payloads")
	}
	conn.Close()
	if len(hits) != 0 {
		t.Fatal("loopback must not generate decoy signal")
	}
	if hit, ok := decoyPeer(net.ParseIP("2606:4700::1234"), 2222); !ok || !hit.fast || hit.event.IP.String() != "2606:4700::1234" {
		t.Fatalf("unexpected public decoy observation: %+v", hit)
	}
}
