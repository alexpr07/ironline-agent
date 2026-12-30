package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func socketLine(local, remote, state string, uid, inode int) string {
	return fmt.Sprintf("0: %s %s %s 0:0 00:0 0 %d 0 %d\n", local, remote, state, uid, inode)
}

func TestListeningSocketRows(t *testing.T) {
	other := "00000000:0000"
	local6 := "00000000000000000000000000000000:0000"
	own := map[string]bool{"99": true}
	for _, test := range []struct {
		label, proto, local, remote, state string
		inode                              int
		want                               bool
	}{
		{"wildcard TCP", "tcp", "00000000:01BB", other, "0A", 12, true},
		{"private interface (may be NAT exposed)", "tcp", "0200000A:01BB", other, "0A", 12, true},
		{"TCP established", "tcp", "0200000A:01BB", "08080808:1234", "01", 12, false},
		{"IPv4 loopback 127/8", "tcp", "0200007F:01BB", other, "0A", 12, false},
		{"IPv4 link-local", "tcp", "0100FEA9:01BB", other, "0A", 12, false},
		{"IPv6 link-local", "tcp", "000080FE000000000000000001000000:01BB", local6, "0A", 12, false},
		{"IPv6 loopback", "tcp", "00000000000000000000000001000000:01BB", local6, "0A", 12, false},
		{"IPv4-mapped loopback", "tcp", "0000000000000000FFFF00000100007F:01BB", local6, "0A", 12, false},
		{"wildcard TCP6", "tcp", "00000000000000000000000000000000:01BB", local6, "0A", 12, true},
		{"unconnected UDP", "udp", "00000000:0035", other, "07", 12, true},
		{"unconnected UDP6", "udp", "00000000000000000000000000000000:0035", local6, "07", 12, true},
		{"connected UDP", "udp", "0200000A:DEAD", "08080808:0035", "01", 12, false},
		{"active owned TCP decoy", "tcp", "00000000:08AE", other, "0A", 99, false},
		{"different process on decoy port", "tcp", "00000000:08AE", other, "0A", 12, true},
		{"UDP using same number as decoy", "udp", "00000000:08AE", other, "07", 99, true},
	} {
		t.Run(test.label, func(t *testing.T) {
			entry, ok := parseListener(socketLine(test.local, test.remote, test.state, 0, test.inode), test.proto, own)
			if ok != test.want {
				t.Fatalf("reported=%t, want %t", ok, test.want)
			}
			if ok && (entry.Proto != test.proto || entry.Port == 0 || entry.UID == nil || *entry.UID != 0) {
				t.Fatalf("incorrect structured socket: %+v", entry)
			}
		})
	}
}

func TestListeningSnapshotAttributionAndBounds(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"net", "self/fd", "42/fd", "43/fd"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	const header = "sl local_address rem_address st tx_queue\n"
	tcp := socketLine("00000000:01BB", "00000000:0000", "0A", 33, 12) +
		socketLine("00000000:0913", "00000000:0000", "0A", 0, 99)
	udp := socketLine("00000000:0035", "00000000:0000", "07", 0, 55)
	for path, text := range map[string]string{
		"net/tcp": header + tcp, "net/udp": header + udp, "net/tcp6": header +
			socketLine("00000000000000000000000000000000:01BB", "00000000000000000000000000000000:0000", "0A", 33, 13),
		"net/udp6": header, "42/comm": "nginx\n", "42/status": "Uid:\t33\t33\t33\t33\n",
		"43/comm": "/sensitive/path\n", "43/status": "Uid:\t0\t0\t0\t0\n",
		"42/fd/7": "", "43/fd/1": "", "self/fd/5": "",
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	readlink := func(path string) (string, error) {
		name, _ := filepath.Rel(root, path)
		switch filepath.ToSlash(name) {
		case "42/fd/7":
			return "socket:[12]", nil
		case "43/fd/1":
			return "socket:[55]", nil
		case "self/fd/5":
			return "socket:[99]", nil
		}
		return "", os.ErrNotExist
	}
	ports, truncated := snapshotListeners(root, readlink)
	out, _ := json.Marshal(ports)
	if truncated || string(out) != `[{"proto":"tcp","port":443,"comm":"nginx","uid":33},{"proto":"udp","port":53,"uid":0}]` {
		t.Fatalf("incorrect snapshot: %s", out)
	}
	var many strings.Builder
	many.WriteString(header)
	for port := 8080; port >= 8000; port-- {
		many.WriteString(socketLine(fmt.Sprintf("00000000:%04X", port), "00000000:0000", "0A", 0, port))
	}
	if err := os.WriteFile(filepath.Join(root, "net/tcp"), []byte(many.String()), 0600); err != nil {
		t.Fatal(err)
	}
	ports, truncated = snapshotListeners(root, readlink)
	if !truncated || len(ports) != listenerLimit || ports[0].Port != 443 || ports[63].Port != 8062 {
		t.Fatalf("incorrect bounded snapshot: %v %d", truncated, len(ports))
	}
	if err := os.WriteFile(filepath.Join(root, "net/tcp"), []byte("unavailable"), 0600); err != nil {
		t.Fatal(err)
	}
	if ports, _ := snapshotListeners(root, readlink); ports != nil {
		t.Fatal("incomplete proc read must not transmit a baseline")
	}
	empty := []listeningPort{}
	sampleJSON, _ := json.Marshal(report{Listeners: &empty})
	offJSON, _ := json.Marshal(report{})
	var sampleMap, offMap map[string]any
	json.Unmarshal(sampleJSON, &sampleMap)
	json.Unmarshal(offJSON, &offMap)
	if _, exists := offMap["listeners"]; exists || !reflect.DeepEqual(sampleMap["listeners"], []any{}) {
		t.Fatal("empty baseline must differ from omitted field")
	}
}

func TestListenerTrackerFiltersTransients(t *testing.T) {
	scan := func(ports ...uint16) []listeningPort {
		out := make([]listeningPort, len(ports))
		for i, port := range ports {
			out[i] = listeningPort{Proto: "udp", Port: port}
		}
		return out
	}
	keys := func(ports []listeningPort) []uint16 {
		out := make([]uint16, len(ports))
		for i, port := range ports {
			out[i] = port.Port
		}
		slices.Sort(out)
		return out
	}
	var tracker listenerTracker
	// First scan after startup reports everything: no transient history exists.
	reported, confirmed := tracker.observe(scan(53, 34740))
	if len(reported) != 2 || len(confirmed) != 0 {
		t.Fatalf("first scan: reported %v confirmed %v", keys(reported), len(confirmed))
	}
	// A DNS-class transient from the first scan vanishes; a brand new socket is not yet reported.
	reported, confirmed = tracker.observe(scan(53, 34741))
	if got := keys(reported); !slices.Equal(got, []uint16{53}) || len(confirmed) != 0 {
		t.Fatalf("second scan: reported %v confirmed %v", got, len(confirmed))
	}
	// The new socket persists: reported now, confirmed as a new listener.
	reported, confirmed = tracker.observe(scan(53, 34741))
	if got := keys(reported); !slices.Equal(got, []uint16{53, 34741}) {
		t.Fatalf("third scan reported %v", got)
	}
	if got := keys(confirmed); !slices.Equal(got, []uint16{34741}) {
		t.Fatalf("third scan confirmed %v", got)
	}
	// Steady state: no further confirmations, transients never appear.
	reported, confirmed = tracker.observe(scan(53, 34741, 40000))
	if got := keys(reported); !slices.Equal(got, []uint16{53, 34741}) || len(confirmed) != 0 {
		t.Fatalf("fourth scan: reported %v confirmed %v", got, len(confirmed))
	}
	// A socket absent for one scan loses its persistence when it returns.
	reported, _ = tracker.observe(scan(53))
	reported, confirmed = tracker.observe(scan(53, 34741))
	if got := keys(reported); !slices.Equal(got, []uint16{53}) || len(confirmed) != 0 {
		t.Fatalf("returning socket: reported %v confirmed %v", got, len(confirmed))
	}
	// Reset starts over: everything is reported once again.
	tracker.reset()
	reported, confirmed = tracker.observe(scan(53, 34741))
	if len(reported) != 2 || len(confirmed) != 0 {
		t.Fatalf("after reset: reported %v confirmed %v", keys(reported), len(confirmed))
	}
}
