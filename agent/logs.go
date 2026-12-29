package main

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type logKind int

const (
	authLog logKind = iota
	webLog
	mysqlLog
	postgresLog
	mailLog
)

var paths = map[string]logKind{
	"/var/log/auth.log": authLog, "/var/log/nginx/access.log": webLog, "/var/log/apache2/access.log": webLog,
	"/var/log/secure": authLog, "/var/log/httpd/access_log": webLog,
	"/var/log/mysql/error.log": mysqlLog, "/var/log/mariadb/mariadb.log": mysqlLog,
	"/var/log/mail.log": mailLog, "/var/log/maillog": mailLog,
}

var sshFailure = regexp.MustCompile(`\bsshd(?:-session)?\[\d+\]: (?:Failed password for |Invalid user ).* from ([0-9A-Fa-f:.]+) port \d+(?: |$)`)
var accessLine = regexp.MustCompile(`^(?:\S+ )?(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^ "]+) [^"]*" (\d{3})(?: |$)`)
var mysqlFailure = regexp.MustCompile(`Access denied for user '[^']*'@'([0-9A-Fa-f:.]+)'`)
var pgPeer = regexp.MustCompile(`(?:^|\s)([0-9A-Fa-f:.]+)\(\d+\)(?:\s|$)|(?:^|\s)host=([0-9A-Fa-f:.]+)(?:\s|$)`)
var mailAuth = regexp.MustCompile(`(?i)\bpostfix/(?:submission/|smtps/)?smtpd\[\d+\]: warning: [^\s\[]*\[([0-9a-f:.]+)\]: SASL [A-Z0-9_-]+ authentication failed\b`)
var mailReject = regexp.MustCompile(`(?i)\bpostfix/(?:submission/|smtps/)?smtpd\[\d+\]: NOQUEUE: reject: [^ \r\n]+ from [^\s\[]*\[([0-9a-f:.]+)\]: [45]\d{2}\b`)
var mailBounce = regexp.MustCompile(`(?i)\bpostfix/smtp\[\d+\]: [A-Z0-9]+: .*?\brelay=[^\s\[]*\[([0-9a-f:.]+)\]:(25|465|587), .*?\bstatus=bounced\b`)

type sighting struct {
	activity hunterItem
	event    defenseEvent
	path     [32]byte
	fast     bool
}

func logSighting(kind logKind, line string) (sighting, bool) {
	var hit sighting
	var address string
	switch kind {
	case authLog:
		if m := sshFailure.FindStringSubmatch(line); m != nil {
			address, hit.event.Kind = m[1], "ssh-bruteforce"
		}
	case mysqlLog:
		if m := mysqlFailure.FindStringSubmatch(line); m != nil {
			address, hit.event.Kind = m[1], "db-bruteforce"
		}
	case postgresLog:
		prefix, message, ok := strings.Cut(line, "FATAL:")
		if ok && strings.Contains(message, "password authentication failed") {
			if m := pgPeer.FindStringSubmatch(prefix); m != nil {
				address, hit.event.Kind = m[1]+m[2], "db-bruteforce"
			}
		}
	case mailLog:
		switch {
		case mailAuth.MatchString(line):
			address, hit.event.Signal = mailAuth.FindStringSubmatch(line)[1], "auth"
		case mailReject.MatchString(line):
			address, hit.event.Signal = mailReject.FindStringSubmatch(line)[1], "reject"
		case mailBounce.MatchString(line):
			match := mailBounce.FindStringSubmatch(line)
			port := map[string]uint16{"25": 25, "465": 465, "587": 587}
			address, hit.event.Signal, hit.event.Port = match[1], "bounce", port[match[2]]
		default:
			return hit, false
		}
		hit.event.Kind = "mail-spam-burst"
	case webLog:
		m := accessLine.FindStringSubmatch(line)
		if m == nil || !strings.HasPrefix(m[4], "/") {
			return hit, false
		}
		path, _, _ := strings.Cut(m[4], "?")
		path, err := url.PathUnescape(path)
		if err != nil {
			return hit, false
		}
		path = strings.ToLower(path)
		sensitive := false
		for _, segment := range strings.Split(path, "/") {
			switch segment {
			case ".env", ".git", ".htpasswd", "phpinfo.php", "webshell.php":
				sensitive = true
			}
		}
		switch {
		case sensitive:
			hit.event.Signal = "sensitive"
		case m[5] == "400" || m[5] == "401" || m[5] == "403" || m[5] == "404" || m[5] == "500":
			hit.event.Signal = "errors"
		default:
			return hit, false
		}
		address, hit.event.Kind = m[1], "web-probe"
		hit.path = sha256.Sum256([]byte(path))
	}
	ip, err := netip.ParseAddr(address)
	hit.event.IP = ip.Unmap()
	return hit, err == nil && public(hit.event.IP) && hit.event.Kind != ""
}

type logCursor struct {
	info     os.FileInfo
	offset   int64
	partial  string
	dropping bool
}

func (c *logCursor) read(path string, initial, enabled bool, buffer []byte, emit func(string)) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return
	}
	if c.info == nil || !os.SameFile(c.info, actual) || actual.Size() < c.offset {
		*c = logCursor{info: actual}
	}
	if initial || !enabled {
		c.offset, c.partial, c.dropping = actual.Size(), "", false
		return
	}
	if c.offset == actual.Size() {
		return
	}
	n, _ := file.ReadAt(buffer, c.offset)
	c.offset += int64(n)
	left := string(buffer[:n])
	for left != "" {
		line, rest, complete := strings.Cut(left, "\n")
		if !c.dropping && len(c.partial)+len(line) <= 4096 {
			c.partial += line
		} else {
			c.partial, c.dropping = "", true
		}
		if !complete {
			return
		}
		if !c.dropping {
			emit(c.partial)
		}
		c.partial, c.dropping, left = "", false, rest
	}
}

func tailLogs(ctx context.Context, current func() profile, output chan<- sighting, access *wafLog, hunter *hunterState) {
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	cursors := make(map[string]*logCursor)
	buffer := make([]byte, 16384)
	initial := true
	for {
		p := current()
		active := p.mode != "off"
		collectAccess := active && activeWAF(p.wafMode) && time.Now().Before(p.wafUntil)
		found := make(map[string]bool)
		read := func(path string, kind logKind) {
			if found[path] {
				return
			}
			found[path] = true
			cursor := cursors[path]
			skipExisting := initial || cursor == nil && kind == webLog
			if cursor == nil {
				cursor = &logCursor{}
				cursors[path] = cursor
			}
			cursor.read(path, skipExisting, active, buffer, func(line string) {
				if kind == webLog && collectAccess {
					access.add(line)
				}
				if (kind == webLog || kind == authLog) && p.hunter != nil && active {
					now := time.Now()
					if kind == webLog && hunter.linkWeb(line, now) {
						access.matched.Store(now.Unix())
						return
					}
					hunter.log(kind, line, p)
				}
				if hit, ok := logSighting(kind, line); ok {
					select {
					case output <- hit:
					default:
					}
				}
			})
		}
		for path, kind := range paths {
			read(path, kind)
		}
		if collectAccess || active && p.hunter != nil {
			for _, pattern := range []string{"/var/log/apache2/*access*.log", "/var/log/httpd/*access_log", "/var/log/nginx/*access*.log"} {
				matches, _ := filepath.Glob(pattern)
				for _, path := range matches[:min(len(matches), 128)] {
					read(path, webLog)
				}
			}
			read("/var/log/apache2/ironline-evidence.log", webLog)
			read("/var/log/httpd/ironline-evidence.log", webLog)
		}
		pg, _ := filepath.Glob("/var/log/postgresql/*.log")
		for _, path := range pg[max(0, len(pg)-12):] {
			read(path, postgresLog)
		}
		for path := range cursors {
			if !found[path] {
				delete(cursors, path)
			}
		}
		initial = false
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
