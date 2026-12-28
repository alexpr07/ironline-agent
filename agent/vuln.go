package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const wordpressFloor = "6.9"

type cmsFinding struct {
	CMS     string `json:"cms"`
	Version string `json:"version"`
	Minimum string `json:"minimum"`
}

type securityPosture struct {
	OS       string       `json:"os"`
	Updates  *int         `json:"security_updates"`
	Packages []string     `json:"sample_packages"`
	CMS      []cmsFinding `json:"cms_findings"`
	Scanned  int64        `json:"scanned_at"`
}

var osWord = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
var packageWord = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:-]{0,79}$`)
var securityOrigin = regexp.MustCompile(`(?i)(?:[-/:]security|debian-security)(?:/|,|\s|\)|$)`)
var wpVersion = regexp.MustCompile(`(?m)^\s*\$wp_version\s*=\s*['"]([0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?)['"]\s*;`)

func distro(text string) (string, string) {
	fields := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		key, raw, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && (key == "ID" || key == "VERSION_ID" || key == "ID_LIKE") {
			fields[key] = strings.Trim(strings.TrimSpace(raw), `"'`)
		}
	}
	id, version := fields["ID"], fields["VERSION_ID"]
	label := "unknown"
	if osWord.MatchString(id) {
		label = id
		if osWord.MatchString(version) {
			label += " " + version
		}
	}
	for _, name := range append([]string{id}, strings.Fields(fields["ID_LIKE"])...) {
		switch name {
		case "debian", "ubuntu":
			return label, "apt"
		case "rhel", "fedora", "rocky", "almalinux", "centos", "amzn":
			return label, "dnf"
		}
	}
	return label, ""
}

func packageUpdates(output []byte, manager string) (int, []string) {
	names := []string{}
	seen := map[string]bool{}
	scan := bufio.NewScanner(bytes.NewReader(output))
	for scan.Scan() {
		line := scan.Text()
		parts := strings.Fields(line)
		var name string
		if manager == "apt" && len(parts) >= 3 && parts[0] == "Inst" {
			_, origin, hasOrigin := strings.Cut(line, "(")
			if hasOrigin && securityOrigin.MatchString(origin) {
				name = parts[1]
			}
		}
		if manager == "dnf" && len(parts) == 3 && !strings.Contains(parts[2], ":") {
			base, arch, ok := strings.Cut(parts[0], ".")
			if last := strings.LastIndex(parts[0], "."); last > 0 {
				base, arch = parts[0][:last], parts[0][last+1:]
			}
			if ok && slices.Contains([]string{"noarch", "x86_64", "i686", "aarch64", "ppc64le", "s390x", "src"}, arch) {
				name = base
			}
		}
		if packageWord.MatchString(name) && !seen[name] {
			seen[name] = true
			if len(names) < 10 {
				names = append(names, name)
			}
		}
	}
	return min(len(seen), 10000), names
}

type commandOutput struct{ buffer bytes.Buffer }

func (b *commandOutput) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > 256<<10 {
		return 0, errors.New("package output exceeds limit")
	}
	return b.buffer.Write(p)
}

func checkUpdates(ctx context.Context, manager string) (*int, []string) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch manager {
	case "apt":
		cmd = exec.CommandContext(ctx, "/usr/bin/apt-get", "-s", "upgrade")
	case "dnf":
		cmd = exec.CommandContext(ctx, "/usr/bin/dnf", "--cacheonly", "check-update", "--security", "-q")
	default:
		return nil, []string{}
	}
	var output commandOutput
	cmd.Stdout = &output
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = 500 * time.Millisecond
	if err := cmd.Run(); err != nil {
		var status *exec.ExitError
		if manager != "dnf" || ctx.Err() != nil || !errors.As(err, &status) || status.ExitCode() != 100 {
			return nil, []string{}
		}
		count, names := packageUpdates(output.buffer.Bytes(), manager)
		if count == 0 {
			return nil, []string{}
		}
		return &count, names
	}
	count, names := packageUpdates(output.buffer.Bytes(), manager)
	return &count, names
}

func versionBelow(version, floor string) bool {
	v := strings.Split(version, ".")
	f := strings.Split(floor, ".")
	if len(v) < 2 || len(f) < 2 {
		return false
	}
	for i := range 2 {
		a, errA := strconv.Atoi(v[i])
		b, errB := strconv.Atoi(f[i])
		if errA != nil || errB != nil {
			return false
		}
		if a != b {
			return a < b
		}
	}
	return false
}

func checkCMS(ctx context.Context, roots []string) []cmsFinding {
	findings := []cmsFinding{}
	walkWeb(ctx, roots, maxWalkEntries, func(_ string, dir *os.Root, name, rel string) bool {
		if name != "version.php" || filepath.Base(filepath.Dir(rel)) != "wp-includes" {
			return true
		}
		file, data, err := readScanFile(dir, name, 16<<10)
		if err == nil {
			file.Close()
			if version := wpVersion.FindSubmatch(data); version != nil && versionBelow(string(version[1]), wordpressFloor) {
				findings = append(findings, cmsFinding{"WordPress", string(version[1]), wordpressFloor})
			}
		}
		return len(findings) < 10
	})
	return findings
}

func watchPosture(ctx context.Context, roots []string, output chan<- securityPosture) {
	tick := time.NewTicker(6 * time.Hour)
	defer tick.Stop()
	for {
		data, _ := os.ReadFile("/etc/os-release")
		label, manager := distro(string(data))
		updates, packages := checkUpdates(ctx, manager)
		cmsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		cms := checkCMS(cmsCtx, roots)
		cancel()
		select {
		case <-ctx.Done():
			return
		case output <- securityPosture{label, updates, packages, cms, time.Now().Unix()}:
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
