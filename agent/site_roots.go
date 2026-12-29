package main

import (
	"errors"
	"maps"
	"net/netip"
	"path"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"
)

var configFiles = map[string]string{
	"/sftp-config.json": "sftp-config.json", "/.vscode/sftp.json": ".vscode/sftp.json",
	"/.env": ".env", "/.git/config": ".git/config", "/.npmrc": ".npmrc",
	"/auth.json": "auth.json", "/wp-config.php": "wp-config.php",
}

var siteLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func siteRoots(raw string) (map[string]string, error) {
	if raw == "" {
		return nil, nil
	}
	bad := errors.New("IRONLINE_SITE_ROOTS requires up to 64 exact hostnames mapped to dedicated absolute web roots")
	roots := make(map[string]string)
	for entry := range strings.SplitSeq(raw, ",") {
		host, root, ok := strings.Cut(entry, "=")
		if strings.ContainsFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) {
			return nil, bad
		}
		host = strings.ToLower(host)
		if !ok || host == "" || len(host) > 120 || host == "unrecorded" || roots[host] != "" || len(roots) == 64 {
			return nil, bad
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return nil, bad
		}
		for label := range strings.SplitSeq(host, ".") {
			if !siteLabel.MatchString(label) {
				return nil, bad
			}
		}
		if !path.IsAbs(root) || path.Clean(root) != root || len(root) > 512 || strings.ContainsAny(root, "\\=") ||
			strings.ContainsFunc(entry, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return nil, bad
		}
		if _, err := scanRoots(root); runtime.GOOS == "linux" && err != nil {
			return nil, bad
		}
		switch root {
		case "/", "/var", "/var/www", "/srv", "/srv/www", "/home", "/root", "/opt", "/mnt", "/media", "/tmp":
			return nil, bad
		}
		for _, system := range []string{"/etc", "/proc", "/sys", "/dev", "/run", "/boot", "/bin", "/sbin", "/usr", "/lib",
			"/lib64", "/root", "/tmp", "/var/tmp", "/var/lib", "/var/cache", "/var/log", "/var/run", "/var/spool"} {
			if root == system || strings.HasPrefix(root, system+"/") {
				return nil, bad
			}
		}
		roots[host] = root
	}
	return roots, nil
}

var fileCheckSlot = make(chan struct{}, 1)

func boundedFileChecks(items []hunterItem, exact map[int]bool, roots map[string]string) []hunterItem {
	unknown := func(_, _ string) string { return "unknown" }
	select {
	case fileCheckSlot <- struct{}{}:
		done := make(chan []hunterItem, 1)
		deadline := time.Now().Add(150 * time.Millisecond)
		go func() {
			defer func() { <-fileCheckSlot }()
			checked := make([]hunterItem, len(items))
			for i, item := range items {
				checked[i] = maps.Clone(item)
			}
			annotateFileChecks(checked, exact, roots, func(root, rel string) string {
				if time.Now().After(deadline) {
					return "unknown"
				}
				return inspectConfigFile(root, rel)
			})
			done <- checked
		}()
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		select {
		case checked := <-done:
			return checked
		case <-timer.C:
			// The background reader may still be waiting on a mount.
			fallback := make([]hunterItem, len(items))
			for i, item := range items {
				fallback[i] = maps.Clone(item)
			}
			annotateFileChecks(fallback, exact, roots, unknown)
			return fallback
		}
	default:
		annotateFileChecks(items, exact, roots, unknown)
		return items
	}
}

func exactConfigRead(method, target string) bool {
	return (method == "GET" || method == "HEAD") && configFiles[target] != ""
}

func annotateFileChecks(items []hunterItem, exact map[int]bool, roots map[string]string, inspect func(string, string) string) {
	type check struct {
		status string
		at     int64
	}
	cache := make(map[[2]string]check)
	for i, item := range items {
		site, _ := item["site"].(string)
		route, _ := item["route"].(string)
		rel, root := configFiles[route], roots[site]
		if !exact[i] || rel == "" || root == "" {
			continue
		}
		key := [2]string{site, route}
		result, ok := cache[key]
		if !ok {
			result = check{inspect(root, rel), time.Now().Unix()}
			cache[key] = result
		}
		item["file_check"], item["file_checked_at"] = result.status, result.at
	}
}
