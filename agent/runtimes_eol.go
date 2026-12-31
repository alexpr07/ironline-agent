package main

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Runtime end-of-life primitives. Discovery never executes binaries that a
// non-root user could have planted or modified: versions come from the install
// path where possible (nvm/pyenv encode them), and direct execution is limited
// to root-owned, non-world-writable binaries in system locations.

var runtimeVersionInPath = regexp.MustCompile(`v?([0-9]+)\.([0-9]+)\.([0-9]+)`)

// rootOwnedBinary reports whether the resolved file is owned by root and not
// writable by group or others — the minimum bar for executing it during a scan.
func rootOwnedBinary(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return false
	}
	if info.Mode().Perm()&0o022 != 0 {
		return false
	}
	uid, ok := ownerUID(info)
	return ok && uid == 0
}

func uniquePaths(paths []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, path := range paths {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			resolved = path
		}
		if seen[resolved] {
			continue
		}
		seen[resolved] = true
		out = append(out, path)
	}
	return out
}

func globMany(patterns ...string) []string {
	found := []string{}
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err == nil {
			found = append(found, matches...)
		}
	}
	return found
}

// --- node_eol ---

// Upstream security-support end per major line (non-LTS odd lines end early).
var nodeEOL = map[int]int64{
	12: 1651363200, // 2022-05-01
	14: 1682899200, // 2023-05-01
	16: 1694390400, // 2023-09-11
	17: 1685577600, // 2023-06-01
	18: 1745971200, // 2025-04-30
	19: 1685577600, // 2023-06-01
	20: 1777507200, // 2026-04-30
	21: 1717200000, // 2024-06-01
	22: 1809216000, // 2027-04-30
	23: 1748736000, // 2025-06-01
	24: 1830297600, // 2028-04-30
}

func nodeVersions(ctx context.Context) map[string]string {
	// version string -> install path
	candidates := globMany(
		"/usr/bin/node", "/usr/local/bin/node",
		"/opt/node*/bin/node", "/opt/nodejs/bin/node",
		"/root/.nvm/versions/node/*/bin/node", "/home/*/.nvm/versions/node/*/bin/node",
	)
	versions := map[string]string{}
	for _, path := range uniquePaths(candidates) {
		if len(versions) >= 6 {
			break
		}
		var version string
		// nvm-style paths embed the version — no execution needed
		if match := runtimeVersionInPath.FindStringSubmatch(path); match != nil && strings.Contains(path, "nvm") {
			version = "v" + match[1] + "." + match[2] + "." + match[3]
		} else if rootOwnedBinary(path) {
			if output, err := helperOutput(ctx, path, "--version"); err == nil {
				version = strings.TrimSpace(strings.SplitN(string(output), "\n", 2)[0])
			}
		}
		if version != "" {
			versions[version] = path
		}
	}
	return versions
}

func auditNodeEOL(ctx context.Context, check advisorCheck) []auditResult {
	versions := nodeVersions(ctx)
	if len(versions) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "not_applicable", Coverage: "complete",
			Fact: map[string]any{"detail": "no node.js installation found"}}}
	}
	now := time.Now().Unix()
	results := []auditResult{}
	for version, path := range versions {
		major := 0
		if match := regexp.MustCompile(`^v?([0-9]+)`).FindStringSubmatch(version); match != nil {
			major, _ = strconv.Atoi(match[1])
		}
		subject := "node " + version
		fact := map[string]any{"version": version, "path": path}
		if major == 0 {
			results = append(results, auditResult{CheckID: check.ID, Subject: subject, Outcome: "unknown", Coverage: "partial", Fact: fact})
			continue
		}
		fact["major"] = major
		eol, known := nodeEOL[major]
		switch {
		case major < 12:
			fact["detail"] = "release line older than the table — long past end of life"
			results = append(results, auditResult{CheckID: check.ID, Subject: subject, Outcome: "fail", Coverage: "complete", Fact: fact})
		case !known:
			fact["detail"] = "release line newer than the end-of-life table"
			results = append(results, auditResult{CheckID: check.ID, Subject: subject, Outcome: "pass", Coverage: "complete", Fact: fact})
		case major%2 == 1:
			fact["detail"] = "odd-numbered lines are short-lived non-LTS releases"
			fact["support_ended"] = eol
			outcome := "pass"
			if now > eol {
				outcome = "fail"
			}
			results = append(results, auditResult{CheckID: check.ID, Subject: subject, Outcome: outcome, Coverage: "complete", Fact: fact})
		default:
			fact["support_ended"] = eol
			outcome := "pass"
			if now > eol {
				outcome = "fail"
			}
			results = append(results, auditResult{CheckID: check.ID, Subject: subject, Outcome: outcome, Coverage: "complete", Fact: fact})
		}
	}
	return results
}

// --- python_eol ---

var pythonEOL = map[string]int64{
	"3.7":  1687824000, // 2023-06-27
	"3.8":  1728259200, // 2024-10-07
	"3.9":  1761868800, // 2025-10-31
	"3.10": 1793404800, // 2026-10-31
	"3.11": 1824940800, // 2027-10-31
	"3.12": 1856563200, // 2028-10-31
	"3.13": 1888099200, // 2029-10-31
}

var pythonVersionOutput = regexp.MustCompile(`Python ([0-9]+)\.([0-9]+)`)

func auditPythonEOL(ctx context.Context, check advisorCheck) []auditResult {
	type install struct {
		path    string
		version string // "3.10" branch
		distro  bool
	}
	installs := map[string]install{} // branch -> install
	consider := func(path, branch string, distro bool) {
		if branch == "" {
			return
		}
		if _, exists := installs[branch]; !exists {
			installs[branch] = install{path: path, version: branch, distro: distro}
		}
	}
	// distro python: /usr/bin/python3.x — version embedded in the binary name, no execution
	for _, path := range globMany("/usr/bin/python3.[0-9]*") {
		name := filepath.Base(path)
		branch := strings.TrimPrefix(name, "python")
		consider(path, branch, true)
	}
	// self-managed: /usr/local + /opt + pyenv — names/paths carry versions
	for _, path := range globMany(
		"/usr/local/bin/python3.[0-9]*", "/opt/python*/bin/python3",
		"/root/.pyenv/versions/*/bin/python", "/home/*/.pyenv/versions/*/bin/python",
	) {
		if match := runtimeVersionInPath.FindStringSubmatch(path); match != nil {
			consider(path, match[1]+"."+match[2], false)
			continue
		}
		name := filepath.Base(path)
		if strings.HasPrefix(name, "python3.") {
			consider(path, strings.TrimPrefix(name, "python"), false)
			continue
		}
		// bare python3 in self-managed locations — execute only if root-owned
		if rootOwnedBinary(path) {
			if output, err := helperOutput(ctx, path, "--version"); err == nil {
				if match := pythonVersionOutput.FindStringSubmatch(string(output)); match != nil {
					consider(path, match[1]+"."+match[2], false)
				}
			}
		}
	}
	results := []auditResult{}
	// python 2 is unconditionally end of life since 2020
	py2 := globMany("/usr/bin/python2", "/usr/local/bin/python2")
	if len(py2) > 0 {
		results = append(results, auditResult{CheckID: check.ID, Subject: "python2", Outcome: "fail", Coverage: "complete",
			Fact: map[string]any{"detail": "python 2 has been end of life since 2020-01-01", "path": py2[0]}})
	}
	if len(installs) == 0 && len(results) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "not_applicable", Coverage: "complete",
			Fact: map[string]any{"detail": "no python installation found"}}}
	}
	now := time.Now().Unix()
	for branch, inst := range installs {
		subject := "python" + branch
		fact := map[string]any{"branch": branch, "path": inst.path}
		if inst.distro {
			fact["detail"] = "distribution-managed runtime — security fixes are backported for the life of the OS release"
			results = append(results, auditResult{CheckID: check.ID, Subject: subject, Outcome: "pass", Coverage: "complete", Fact: fact})
			continue
		}
		eol, known := pythonEOL[branch]
		if !known {
			outcome := "pass"
			detail := "release branch newer than the end-of-life table"
			if branch < "3.7" {
				outcome = "fail"
				detail = "release branch older than the table — long past end of life"
			}
			fact["detail"] = detail
			results = append(results, auditResult{CheckID: check.ID, Subject: subject, Outcome: outcome, Coverage: "complete", Fact: fact})
			continue
		}
		fact["support_ended"] = eol
		fact["detail"] = "self-managed installation — upstream end-of-life applies"
		outcome := "pass"
		if now > eol {
			outcome = "fail"
		}
		results = append(results, auditResult{CheckID: check.ID, Subject: subject, Outcome: outcome, Coverage: "complete", Fact: fact})
	}
	return results
}
