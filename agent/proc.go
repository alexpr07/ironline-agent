package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type socketTuple struct{ local, remote netip.AddrPort }

func procEndpoint(text string) (netip.AddrPort, bool) {
	host, portText, ok := strings.Cut(text, ":")
	port, portErr := strconv.ParseUint(portText, 16, 16)
	if !ok || portErr != nil || (len(host) != 8 && len(host) != 32) {
		return netip.AddrPort{}, false
	}
	var bytes [16]byte
	for i := 0; i < len(host)/8; i++ {
		word, err := strconv.ParseUint(host[i*8:i*8+8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		binary.NativeEndian.PutUint32(bytes[i*4:i*4+4], uint32(word))
	}
	ip, _ := netip.AddrFromSlice(bytes[:len(host)/2])
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), true
}

func findSockets(path string, wanted map[socketTuple]bool, found map[string]socketMatch) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()
	lines := bufio.NewScanner(io.LimitReader(file, 2<<20))
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) < 10 || fields[9] == "0" || fields[3] == "0A" {
			continue
		}
		local, lOK := procEndpoint(fields[1])
		remote, rOK := procEndpoint(fields[2])
		tuple := socketTuple{local, remote}
		if !lOK || !rOK || !wanted[tuple] {
			continue
		}
		rawUID, err := strconv.ParseUint(fields[7], 10, 32)
		if err == nil {
			found[fields[9]] = socketMatch{tuple, uint32(rawUID)}
		}
	}
}

type socketMatch struct {
	tuple socketTuple
	uid   uint32
}

func boundedDir(path string, limit int) []os.DirEntry {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	entries, _ := f.ReadDir(limit)
	return entries
}

func socketInodes(pid string, readlink func(string) (string, error), visit func(string) bool) {
	dir := filepath.Join(pid, "fd")
	for _, fd := range boundedDir(dir, 256) {
		link, err := readlink(filepath.Join(dir, fd.Name()))
		inode, ok := strings.CutPrefix(link, "socket:[")
		if err == nil && ok && strings.HasSuffix(inode, "]") && visit(inode[:len(inode)-1]) {
			return
		}
	}
}

func effectiveUID(path string) (uint32, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(value)
			if len(fields) < 2 {
				return 0, false
			}
			id, err := strconv.ParseUint(fields[1], 10, 32)
			return uint32(id), err == nil
		}
	}
	return 0, false
}

func processClass(comm string) (known, fast bool) {
	switch comm {
	case "sh", "bash", "dash", "nc", "ncat", "netcat", "socat":
		return true, true
	case "curl", "wget", "nginx", "apache2", "httpd", "php-fpm", "www-data", "mysqld", "mariadbd", "mysql",
		"postgres", "redis-server", "mongod":
		return true, false
	}
	if strings.HasPrefix(comm, "php-fpm") {
		return true, false
	}
	return false, false
}

func attribute(root string, wanted map[socketTuple]bool, services map[uint32]bool, readlink func(string) (string, error), mailUIDs ...map[uint32]bool) []sighting {
	matches := map[string]socketMatch{}
	for _, name := range []string{"tcp", "tcp6"} {
		findSockets(filepath.Join(root, "net", name), wanted, matches)
	}
	if len(matches) == 0 {
		return nil
	}
	var findings []sighting
	for _, entry := range boundedDir(root, 768) {
		if _, err := strconv.ParseUint(entry.Name(), 10, 32); err != nil {
			continue
		}
		pid := filepath.Join(root, entry.Name())
		uid, ok := effectiveUID(filepath.Join(pid, "status"))
		web := len(mailUIDs) > 0 && mailUIDs[0][uid]
		if !ok || !services[uid] && !web {
			continue
		}
		data, err := os.ReadFile(filepath.Join(pid, "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(data))
		known, fast := processClass(comm)
		hunting := len(mailUIDs) > 1
		if !known && !web && !hunting {
			continue
		}
		if strings.HasPrefix(comm, "php-fpm") {
			comm = "php-fpm"
		}
		socketInodes(pid, readlink, func(inode string) bool {
			match, found := matches[inode]
			if !found || match.uid != uid {
				return false
			}
			remote := match.tuple.remote
			if web && smtpPort(remote.Port()) {
				findings = append(findings, sighting{event: defenseEvent{IP: remote.Addr(), Kind: "mail-spam-burst",
					Count: 1, Port: remote.Port(), Signal: "service"}, fast: true})
				delete(matches, inode)
				return len(matches) == 0
			}
			if !known || !services[uid] {
				if hunting && services[uid] {
					name := hunterText(comm, 64)
					if name != "" {
						findings = append(findings, sighting{event: defenseEvent{IP: remote.Addr()}, activity: hunterItem{
							"type": "egress", "process": name, "account": "service", "port": remote.Port()}})
						delete(matches, inode)
						return len(matches) == 0
					}
				}
				return false
			}
			findings = append(findings, sighting{event: defenseEvent{IP: remote.Addr(), Kind: "process-egress",
				Count: 1, Port: remote.Port(), Comm: comm, UID: uid, Source: "proc"}, fast: fast})
			delete(matches, inode)
			return len(matches) == 0
		})
		if len(matches) == 0 {
			return findings
		}
	}
	return findings
}

func serviceUIDs() map[uint32]bool {
	return namedUIDs("www-data", "nginx", "apache", "apache2", "php-fpm", "mysql", "postgres", "redis", "mongodb")
}

func namedUIDs(names ...string) map[uint32]bool {
	result := map[uint32]bool{}
	for _, name := range names {
		if account, err := user.Lookup(name); err == nil {
			if id, err := strconv.ParseUint(account.Uid, 10, 32); err == nil && id != 0 {
				result[uint32(id)] = true
			}
		}
	}
	return result
}

func watchProcesses(ctx context.Context, input <-chan socketTuple, output chan<- sighting, current func() profile) {
	services := serviceUIDs()
	web := namedUIDs("www-data", "nginx", "apache", "apache2", "php-fpm")
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	pending := make(map[socketTuple]bool)
	for {
		select {
		case <-ctx.Done():
			return
		case tuple := <-input:
			if len(pending) < 64 {
				pending[tuple] = true
			}
		case <-tick.C:
			if len(pending) != 0 && (len(services) != 0 || len(web) != 0) {
				options := []map[uint32]bool{web}
				if current().hunter != nil {
					options = append(options, nil)
				}
				for _, hit := range attribute("/proc", pending, services, os.Readlink, options...) {
					select {
					case output <- hit:
					default:
					}
				}
			}
			clear(pending)
		}
	}
}

func procCandidate(item sample) (socketTuple, bool) {
	if item.direction != "out" || !item.tcp || !item.local.IsValid() || !public(item.ip) ||
		item.port == 0 || item.port == 53 || item.port == 80 || item.port == 443 {
		return socketTuple{}, false
	}
	return socketTuple{item.local, netip.AddrPortFrom(item.ip, item.port)}, true
}
