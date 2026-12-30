package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const listenerLimit = 64

var listenerComm = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,15}$`)

type listeningPort struct {
	Proto string  `json:"proto"`
	Port  uint16  `json:"port"`
	Comm  string  `json:"comm,omitempty"`
	UID   *uint32 `json:"uid,omitempty"`
}

type listenerKey struct {
	proto string
	port  uint16
}

type listeningSocket struct {
	listeningPort
	inode string
}

func parseListener(line, proto string, ownSockets map[string]bool) (listeningSocket, bool) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return listeningSocket{}, false
	}
	local, ok := procEndpoint(fields[1])
	ip := local.Addr()
	if !ok || local.Port() == 0 || (!ip.IsUnspecified() && !ip.IsGlobalUnicast()) || ip.IsLoopback() {
		return listeningSocket{}, false
	}
	if proto == "tcp" {
		if fields[3] != "0A" || (slices.Contains(decoyPorts, local.Port()) && ownSockets[fields[9]]) {
			return listeningSocket{}, false
		}
	} else {
		remote, ok := procEndpoint(fields[2])
		if !ok || !remote.Addr().IsUnspecified() || remote.Port() != 0 {
			return listeningSocket{}, false
		}
	}
	socket := listeningSocket{listeningPort: listeningPort{Proto: proto, Port: local.Port()}, inode: fields[9]}
	if value, err := strconv.ParseUint(fields[7], 10, 32); err == nil && value < 4294967295 {
		uid := uint32(value)
		socket.UID = &uid
	}
	return socket, true
}

func readListeners(path, proto string, optional bool, ownSockets map[string]bool, rows map[listenerKey]listeningSocket) bool {
	file, err := os.Open(path)
	if err != nil {
		return optional && errors.Is(err, os.ErrNotExist)
	}
	defer file.Close()
	bounded := &io.LimitedReader{R: file, N: 2 << 20}
	lines := bufio.NewScanner(bounded)
	if !lines.Scan() || !strings.Contains(lines.Text(), "local_address") {
		return false
	}
	for lines.Scan() {
		if socket, ok := parseListener(lines.Text(), proto, ownSockets); ok {
			key := listenerKey{socket.Proto, socket.Port}
			if previous, exists := rows[key]; !exists || previous.inode == "0" {
				rows[key] = socket
			}
		}
	}
	return lines.Err() == nil && bounded.N > 0
}

func snapshotListeners(root string, readlink func(string) (string, error)) ([]listeningPort, bool) {
	ownSockets := map[string]bool{}
	socketInodes(filepath.Join(root, "self"), readlink, func(inode string) bool {
		ownSockets[inode] = true
		return false
	})
	rows := map[listenerKey]listeningSocket{}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if !readListeners(filepath.Join(root, "net", name), name[:3], len(name) == 4, ownSockets, rows) {
			return nil, false
		}
	}
	keys := make([]listenerKey, 0, len(rows))
	for key := range rows {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b listenerKey) int {
		if a.proto != b.proto {
			return strings.Compare(a.proto, b.proto)
		}
		return int(a.port) - int(b.port)
	})
	truncated := len(keys) > listenerLimit
	keys = keys[:min(len(keys), listenerLimit)]
	ports := make([]listeningPort, len(keys))
	inodes := make(map[string]int, len(keys))
	for i, key := range keys {
		socket := rows[key]
		ports[i] = socket.listeningPort
		if socket.inode != "0" {
			inodes[socket.inode] = i
		}
	}
	attributeListeners(root, ports, inodes, readlink)
	return ports, truncated
}

func attributeListeners(root string, ports []listeningPort, inodes map[string]int, readlink func(string) (string, error)) {
	if len(inodes) == 0 {
		return
	}
	for _, entry := range boundedDir(root, 768) {
		if _, err := strconv.ParseUint(entry.Name(), 10, 32); err != nil {
			continue
		}
		pid := filepath.Join(root, entry.Name())
		raw, err := os.ReadFile(filepath.Join(pid, "comm"))
		comm := strings.TrimSuffix(string(raw), "\n")
		if err != nil || !listenerComm.MatchString(comm) {
			continue
		}
		uid, hasUID := effectiveUID(filepath.Join(pid, "status"))
		socketInodes(pid, readlink, func(inode string) bool {
			index, found := inodes[inode]
			if !found {
				return false
			}
			port := &ports[index]
			if hasUID && port.UID != nil && *port.UID != uid {
				return false
			}
			port.Comm = comm
			if port.UID == nil && hasUID {
				port.UID = &uid
			}
			delete(inodes, inode)
			return len(inodes) == 0
		})
		if len(inodes) == 0 {
			return
		}
	}
}

type listenerTracker struct {
	prev    map[listenerKey]bool
	pending map[listenerKey]bool
	started bool
}

// observe classifies one scan. Only sockets present in two consecutive scans
// are reported: a transient socket, such as an unconnected UDP client socket
// caught mid-query, cannot receive traffic long enough to matter. Keys first
// seen in the previous scan and still present are confirmed as new listeners.
// The first scan after startup reports everything, since no history exists.
func (t *listenerTracker) observe(scan []listeningPort) (reported []listeningPort, confirmed []listeningPort) {
	current := make(map[listenerKey]bool, len(scan))
	for _, port := range scan {
		current[listenerKey{port.Proto, port.Port}] = true
	}
	if !t.started {
		t.started = true
		t.prev = current
		t.pending = map[listenerKey]bool{}
		return scan, nil
	}
	reported = make([]listeningPort, 0, len(scan))
	for _, port := range scan {
		key := listenerKey{port.Proto, port.Port}
		if !t.prev[key] {
			continue
		}
		reported = append(reported, port)
		if t.pending[key] {
			confirmed = append(confirmed, port)
		}
	}
	pending := make(map[listenerKey]bool)
	for key := range current {
		if !t.prev[key] {
			pending[key] = true
		}
	}
	t.prev, t.pending = current, pending
	return reported, confirmed
}

func (t *listenerTracker) reset() {
	*t = listenerTracker{}
}
