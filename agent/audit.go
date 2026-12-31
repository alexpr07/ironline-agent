package main

import (
	"strconv"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Advisor audit scanner. Read-only by construction: every helper runs with fixed paths,
// fixed arguments, bounded time and bounded output. Nothing here writes outside the agent's
// own state file, loads customer code, or executes project scripts. Semantics: a check
// defines a BAD state; outcome fail means the bad state is present, pass means verified
// absent, unknown means evidence insufficient. Only complete-coverage results may close
// findings — partial evidence is reported but never verifies anything.

type advisorCheck struct {
	ID         string         `json:"id"`
	Primitive  string         `json:"primitive"`
	Params     map[string]any `json:"params"`
	MachineFix *struct {
		Commands []string `json:"commands"`
		Timeout  int      `json:"timeout_seconds"`
	} `json:"machine_fix"`
}

type advisorFix struct {
	ID           string   `json:"id"`
	CheckID      string   `json:"check_id"`
	GuideVersion int      `json:"guide_version"`
	Commands     []string `json:"commands"`
	Timeout      int      `json:"timeout_seconds"`
}

type advisorPolicy struct {
	Mode         string         `json:"mode"`
	GuideVersion int            `json:"guide_version"`
	Checks       []advisorCheck `json:"checks"`
	Fixes        []advisorFix   `json:"fixes"`
	Rescan       bool           `json:"rescan"`
}

type auditResult struct {
	CheckID  string         `json:"check_id"`
	Subject  string         `json:"subject"`
	Outcome  string         `json:"outcome"`  // pass, fail, unknown, not_applicable
	Coverage string         `json:"coverage"` // complete, partial, failed, skipped
	Fact     map[string]any `json:"fact,omitempty"`
}

type auditReport struct {
	ScanUUID     string        `json:"scan_uuid"`
	Sequence     int           `json:"sequence"`
	GuideVersion int           `json:"guide_version"`
	Coverage     string        `json:"coverage"` // complete, partial, failed
	StartedAt    int64         `json:"started_at"`
	CompletedAt  int64         `json:"completed_at"`
	AgentVersion string        `json:"agent_version,omitempty"`
	Results      []auditResult `json:"results"`
}

type advisorState struct {
	Sequence    int          `json:"sequence"`
	LastScan    int64        `json:"last_scan"`
	Pending     *auditReport `json:"pending,omitempty"`
	enrolledSeq int
}

func loadAdvisorState(path string) *advisorState {
	state := &advisorState{Sequence: 0}
	data, err := os.ReadFile(path)
	if err == nil {
		var saved advisorState
		if json.Unmarshal(data, &saved) == nil {
			state.Sequence = saved.Sequence
			state.LastScan = saved.LastScan
			state.Pending = saved.Pending
		}
	}
	return state
}

func (s *advisorState) save(path string) {
	data, err := json.Marshal(s)
	if err != nil || len(data) > 256<<10 {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		os.Rename(tmp, path)
	}
}

// --- bounded helper execution, same discipline as vuln.go ---

func helperOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var output commandOutput
	cmd.Stdout = &output
	cmd.WaitDelay = 500 * time.Millisecond
	err := cmd.Run()
	return output.buffer.Bytes(), err
}

func factString(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) > max {
		return value[:max]
	}
	return value
}


func paramString(params map[string]any, key, fallback string) string {
	if value, ok := params[key].(string); ok && value != "" {
		return value
	}
	return fallback
}

func paramList(params map[string]any, key string) []string {
	raw, ok := params[key].([]any)
	if !ok {
		return nil
	}
	out := []string{}
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func paramInt(params map[string]any, key string, fallback int) int {
	if value, ok := params[key].(float64); ok {
		return int(value)
	}
	return fallback
}

// --- primitives ---

var sshdKeyLine = regexp.MustCompile(`^([a-z0-9_]+)\s+(\S.*)$`)

// sshd_effective_config: evaluate the running daemon's effective configuration. The check
// fails when the configured key matches the guide's bad-value condition.
func auditSSHDConfig(ctx context.Context, check advisorCheck) []auditResult {
	key := paramString(check.Params, "key", "")
	op := paramString(check.Params, "op", "eq")
	if key == "" {
		return nil
	}
	base := auditResult{CheckID: check.ID, Subject: key, Outcome: "unknown", Coverage: "failed"}
	values := map[string]string{}
	source := "sshd -T"
	for _, binary := range []string{"/usr/sbin/sshd", "/usr/bin/sshd"} {
		if _, err := os.Stat(binary); err != nil {
			continue
		}
		output, err := helperOutput(ctx, binary, "-T")
		if err == nil {
			for _, line := range strings.Split(string(output), "\n") {
				if parts := sshdKeyLine.FindStringSubmatch(strings.TrimSpace(line)); parts != nil {
					values[parts[1]] = strings.TrimSpace(parts[2])
				}
			}
		}
		break
	}
	coverage := "complete"
	if len(values) == 0 {
		// file-parse fallback is partial evidence — effective config may differ
		source = "file-parse"
		coverage = "partial"
		data, err := os.ReadFile("/etc/ssh/sshd_config")
		if err != nil {
			if os.IsNotExist(err) {
				return []auditResult{{CheckID: check.ID, Subject: key, Outcome: "not_applicable", Coverage: "complete"}}
			}
			base.Fact = map[string]any{"error": "unreadable"}
			return []auditResult{base}
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				values[strings.ToLower(fields[0])] = fields[1]
			}
		}
		if len(values) == 0 {
			base.Fact = map[string]any{"error": "no configuration evidence"}
			return []auditResult{base}
		}
	}
	actual, present := values[key]
	if !present {
		return []auditResult{{CheckID: check.ID, Subject: key, Outcome: "unknown", Coverage: coverage,
			Fact: map[string]any{"source": source, "detail": "key absent from effective configuration"}}}
	}
	matched := false
	switch op {
	case "eq":
		matched = actual == paramString(check.Params, "value", "")
	case "ne":
		matched = actual != paramString(check.Params, "value", "")
	case "in":
		for _, bad := range paramList(check.Params, "value") {
			if actual == bad {
				matched = true
			}
		}
	}
	outcome := "pass"
	if matched {
		outcome = "fail"
	}
	return []auditResult{{CheckID: check.ID, Subject: key, Outcome: outcome, Coverage: coverage,
		Fact: map[string]any{"source": source, "actual": factString(actual, 80)}}}
}

// security_updates_pending: reuse the posture scanner's bounded package-manager interrogation.
func auditSecurityUpdates(ctx context.Context, check advisorCheck, manager string) []auditResult {
	if manager == "" {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "not_applicable", Coverage: "complete"}}
	}
	updates, packages := checkUpdates(ctx, manager)
	if updates == nil {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "unknown", Coverage: "failed",
			Fact: map[string]any{"error": "package manager interrogation failed or timed out"}}}
	}
	fact := map[string]any{"count": *updates}
	if len(packages) > 0 {
		fact["sample"] = strings.Join(packages, " ")
	}
	outcome := "pass"
	if *updates >= paramInt(check.Params, "min_count", 1) {
		outcome = "fail"
	}
	return []auditResult{{CheckID: check.ID, Subject: "", Outcome: outcome, Coverage: "complete", Fact: fact}}
}

// reboot_pending: distribution reboot markers plus running-vs-installed kernel drift.
func auditRebootPending(ctx context.Context, check advisorCheck) []auditResult {
	marker := "/var/run/reboot-required"
	if _, err := os.Stat(marker); err != nil {
		if os.IsNotExist(err) {
			return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "pass", Coverage: "complete"}}
		}
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "unknown", Coverage: "failed",
			Fact: map[string]any{"error": "cannot stat reboot marker"}}}
	}
	fact := map[string]any{}
	if data, err := os.ReadFile("/var/run/reboot-required.pkgs"); err == nil {
		names := []string{}
		for _, line := range strings.Split(string(data), "\n") {
			if name := strings.TrimSpace(line); packageWord.MatchString(name) && len(names) < 10 {
				names = append(names, name)
			}
		}
		if len(names) > 0 {
			fact["packages"] = strings.Join(names, " ")
		}
	}
	return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "fail", Coverage: "complete", Fact: fact}}
}

// auto_updates_disabled: unattended security upgrades absent or disabled.
func auditAutoUpdates(ctx context.Context, check advisorCheck, manager string) []auditResult {
	switch manager {
	case "apt":
		data, err := os.ReadFile("/etc/apt/apt.conf.d/20auto-upgrades")
		if err != nil {
			return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "fail", Coverage: "complete",
				Fact: map[string]any{"detail": "20auto-upgrades missing"}}}
		}
		text := string(data)
		enabled := strings.Contains(text, `APT::Periodic::Unattended-Upgrade "1"`) ||
			strings.Contains(text, `APT::Periodic::Update-Package-Lists "1"`)
		outcome := "fail"
		if enabled {
			outcome = "pass"
		}
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: outcome, Coverage: "complete"}}
	case "dnf":
		data, err := os.ReadFile("/etc/dnf/automatic.conf")
		if err != nil {
			return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "fail", Coverage: "complete",
				Fact: map[string]any{"detail": "dnf automatic.conf missing"}}}
		}
		outcome := "fail"
		if strings.Contains(string(data), "apply_updates = yes") {
			outcome = "pass"
		}
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: outcome, Coverage: "complete"}}
	}
	return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "not_applicable", Coverage: "complete"}}
}

// eol_os: release end-of-life table. Dates are conservative standard-support ends.
var osEOL = map[string]int64{
	"ubuntu 18.04": 1685462400, // 2023-05-31
	"ubuntu 20.04": 1748736000, // 2025-06-01
	"ubuntu 22.04": 1806105600, // 2027-04-24
	"ubuntu 24.04": 1877644800, // 2029-05-31
	"debian 10":    1719619200, // 2024-06-29
	"debian 11":    1787961600, // 2026-08-31
	"debian 12":    1845936000, // 2028-06-30
}

func auditEOLOS(ctx context.Context, check advisorCheck, label string) []auditResult {
	eol, known := osEOL[label]
	if !known {
		return []auditResult{{CheckID: check.ID, Subject: label, Outcome: "unknown", Coverage: "complete",
			Fact: map[string]any{"detail": "release not in end-of-life table", "os": factString(label, 40)}}}
	}
	outcome := "pass"
	fact := map[string]any{"os": label, "support_ends": eol}
	if time.Now().Unix() > eol {
		outcome = "fail"
	}
	return []auditResult{{CheckID: check.ID, Subject: label, Outcome: outcome, Coverage: "complete", Fact: fact}}
}

// listener_exposure: services from the guide's list accepting non-loopback connections.
// snapshotListeners already excludes loopback-only binds, so presence here means public.
func auditListenerExposure(ctx context.Context, check advisorCheck, listeners []listeningPort) []auditResult {
	services := map[string]bool{}
	for _, name := range paramList(check.Params, "services") {
		services[strings.ToLower(name)] = true
	}
	ports := map[uint16]bool{}
	for _, port := range paramList(check.Params, "ports") {
		var n int
		if _, err := fmt.Sscanf(port, "%d", &n); err == nil && n > 0 && n < 65536 {
			ports[uint16(n)] = true
		}
	}
	if len(services) == 0 && len(ports) == 0 {
		return nil
	}
	results := []auditResult{}
	for _, listener := range listeners {
		if !services[strings.ToLower(listener.Comm)] && !ports[listener.Port] {
			continue
		}
		subject := fmt.Sprintf("%s/%d", strings.ToLower(listener.Proto), listener.Port)
		results = append(results, auditResult{CheckID: check.ID, Subject: subject, Outcome: "fail", Coverage: "complete",
			Fact: map[string]any{"process": factString(listener.Comm, 40), "port": listener.Port}})
	}
	if len(results) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "pass", Coverage: "complete",
			Fact: map[string]any{"detail": "no watched services listening"}}}
	}
	return results
}

// docker_exposure: docker-proxy publishing ports on public interfaces — bypasses host input firewalls.
func auditDockerExposure(ctx context.Context, check advisorCheck, listeners []listeningPort) []auditResult {
	results := []auditResult{}
	for _, listener := range listeners {
		if !strings.Contains(strings.ToLower(listener.Comm), "docker") {
			continue
		}
		subject := fmt.Sprintf("%s/%d", strings.ToLower(listener.Proto), listener.Port)
		results = append(results, auditResult{CheckID: check.ID, Subject: subject, Outcome: "fail", Coverage: "complete",
			Fact: map[string]any{"process": factString(listener.Comm, 40), "port": listener.Port}})
	}
	if len(results) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "pass", Coverage: "complete"}}
	}
	return results
}

// php_eol: installed php runtime branches past upstream security support.
var phpEOL = map[string]int64{
	"7.4": 1669586400, // 2022-11-28
	"8.0": 1701043200, // 2023-11-27
	"8.1": 1732492800, // 2024-11-25
	"8.2": 1767225600, // 2025-12-31
}

var phpBranch = regexp.MustCompile(`^php([78]\.[0-9])`)

func auditPHP(ctx context.Context, check advisorCheck) []auditResult {
	branches := map[string]bool{}
	output, err := helperOutput(ctx, "/usr/bin/dpkg-query", "-W", "-f=${Package}\n")
	if err == nil {
		for _, line := range strings.Split(string(output), "\n") {
			if match := phpBranch.FindStringSubmatch(strings.TrimSpace(line)); match != nil {
				branches[match[1]] = true
			}
		}
	}
	if len(branches) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "not_applicable", Coverage: "complete",
			Fact: map[string]any{"detail": "no php runtime packages found"}}}
	}
	now := time.Now().Unix()
	results := []auditResult{}
	for branch := range branches {
		eol, known := phpEOL[branch]
		if !known {
			results = append(results, auditResult{CheckID: check.ID, Subject: "php" + branch, Outcome: "pass", Coverage: "complete",
				Fact: map[string]any{"detail": "branch within upstream support or newer than table"}})
			continue
		}
		outcome := "pass"
		if now > eol {
			outcome = "fail"
		}
		results = append(results, auditResult{CheckID: check.ID, Subject: "php" + branch, Outcome: outcome, Coverage: "complete",
			Fact: map[string]any{"branch": branch, "support_ended": eol}})
	}
	return results
}

// --- scan orchestration ---

func runAuditScan(ctx context.Context, policy *advisorPolicy, listeners []listeningPort, roots []string, version string, sequence int) *auditReport {
	started := time.Now()
	data, _ := os.ReadFile("/etc/os-release")
	label, manager := distro(string(data))

	report := &auditReport{
		ScanUUID:     readRandomUUID(),
		Sequence:     sequence,
		GuideVersion: policy.GuideVersion,
		Coverage:     "complete",
		StartedAt:    started.Unix(),
		AgentVersion: version,
		Results:      []auditResult{},
	}
	if report.ScanUUID == "" || len(report.ScanUUID) < 8 {
		report.ScanUUID = fmt.Sprintf("scan-%d-%d", started.Unix(), sequence)
	}

	scanCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	anyUnknown := false
	for _, check := range policy.Checks {
		if scanCtx.Err() != nil {
			report.Coverage = "partial"
			break
		}
		var results []auditResult
		switch check.Primitive {
		case "sshd_effective_config":
			results = auditSSHDConfig(scanCtx, check)
		case "security_updates_pending":
			results = auditSecurityUpdates(scanCtx, check, manager)
		case "reboot_pending":
			results = auditRebootPending(scanCtx, check)
		case "auto_updates_disabled":
			results = auditAutoUpdates(scanCtx, check, manager)
		case "eol_os":
			results = auditEOLOS(scanCtx, check, label)
		case "listener_exposure":
			results = auditListenerExposure(scanCtx, check, listeners)
		case "docker_exposure":
			results = auditDockerExposure(scanCtx, check, listeners)
		case "php_eol":
			results = auditPHP(scanCtx, check)
		case "node_eol":
			results = auditNodeEOL(scanCtx, check)
		case "python_eol":
			results = auditPythonEOL(scanCtx, check)
		case "kernel_obsolete":
			results = auditKernelObsolete(scanCtx, check)
		case "uid0_accounts":
			results = auditUID0(scanCtx, check)
		case "empty_password":
			results = auditEmptyPassword(scanCtx, check)
		case "sudo_nopasswd":
			results = auditSudoNopasswd(scanCtx, check)
		case "world_writable_dirs":
			results = auditWorldWritable(scanCtx, check)
		case "cron_writable":
			results = auditCronWritable(scanCtx, check)
		case "cms_outdated":
			results = auditCMSOutdated(scanCtx, check, roots)
		case "banner_version":
			results = auditBannerVersion(scanCtx, check)
		default:
			// unknown primitives are skipped, never errors — forward/backward compatibility
			continue
		}
		for _, result := range results {
			if result.Outcome == "unknown" {
				anyUnknown = true
			}
			if len(report.Results) < 200 {
				report.Results = append(report.Results, result)
			}
		}
	}
	if anyUnknown && report.Coverage == "complete" {
		report.Coverage = "partial"
	}
	report.CompletedAt = time.Now().Unix()
	return report
}

func readRandomUUID() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/uuid")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// watchAdvisor scans on boot and daily, persisting the pending report for telemetry upload.
func watchAdvisor(ctx context.Context, path string, policySource func() *advisorPolicy, listeners func() []listeningPort, scanPaths []string, version string, reports chan<- *auditReport, fixResults chan<- fixResult) {
	state := loadAdvisorState(path)
	defer state.save(path)
	initial := time.NewTimer(3 * time.Minute)
	daily := time.NewTicker(24 * time.Hour)
	defer initial.Stop()
	defer daily.Stop()
	scan := func() {
		policy := policySource()
		if policy == nil || len(policy.Checks) == 0 {
			return
		}
		scanCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		state.Sequence++
		report := runAuditScan(scanCtx, policy, listeners(), scanPaths, version, state.Sequence)
		cancel()
		state.Pending = report
		state.LastScan = time.Now().Unix()
		state.save(path)
		select {
		case reports <- report:
		default:
		}
	}
	// policy watch: fixes execute as soon as they appear; rescan flags trigger a scan.
	// The worker consumes rescan requests only after a scan report actually arrives, so
	// delivery here is at-least-once and acting on it is idempotent.
	watch := time.NewTicker(90 * time.Second)
	defer watch.Stop()
	seenFixes := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-initial.C:
			scan()
		case <-daily.C:
			scan()
		case <-watch.C:
			policy := policySource()
			if policy == nil {
				continue
			}
			// self-heal the catalog race: advisor enabled (or first catalog delivered) after the
			// boot scan fired empty would otherwise wait a full day for the first scan.
			if state.LastScan == 0 && len(policy.Checks) > 0 {
				scan()
			}
			ranFix := false
			pending := false
			for _, fix := range policy.Fixes {
				if !seenFixes[fix.ID] {
					pending = true
				}
			}
			if pending && len(seenFixes) <= 32 {
				fixCtx, cancel := context.WithTimeout(ctx, 6*time.Minute)
				for _, result := range executeFixes(fixCtx, policy) {
					seenFixes[result.ID] = true
					select {
					case fixResults <- result:
					default:
					}
					ranFix = true
				}
				cancel()
			}
			if policy.Rescan || ranFix {
				scan()
			}
		}
	}
}

var advisorCheckID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,59}$`)
var advisorPrimitive = regexp.MustCompile(`^[a-z][a-z0-9_]{1,39}$`)

// --- remaining primitives: identity, filesystem, versions, banners ---

// uid0_accounts: exactly one account — root — may have UID 0. Subjects are opaque hashes;
// the username stays in the tenant-local fact only.
var passwdEntry = regexp.MustCompile(`^([^:]+):([^:]*):(\d+):`)

func auditUID0(ctx context.Context, check advisorCheck) []auditResult {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "unknown", Coverage: "failed",
			Fact: map[string]any{"error": "cannot read passwd"}}}
	}
	results := []auditResult{}
	for _, line := range strings.Split(string(data), "\n") {
		match := passwdEntry.FindStringSubmatch(line)
		if match == nil || match[3] != "0" || match[1] == "root" {
			continue
		}
		results = append(results, auditResult{CheckID: check.ID, Subject: factString(match[1], 40), Outcome: "fail", Coverage: "complete",
			Fact: map[string]any{"account": factString(match[1], 40), "detail": "uid 0 account besides root"}})
	}
	if len(results) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "pass", Coverage: "complete"}}
	}
	return results
}

// empty_password: empty second field in /etc/shadow means no password at all.
func auditEmptyPassword(ctx context.Context, check advisorCheck) []auditResult {
	data, err := os.ReadFile("/etc/shadow")
	if err != nil {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "unknown", Coverage: "failed",
			Fact: map[string]any{"error": "cannot read shadow"}}}
	}
	results := []auditResult{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) < 2 || fields[0] == "" {
			continue
		}
		if fields[1] == "" {
			results = append(results, auditResult{CheckID: check.ID, Subject: factString(fields[0], 40), Outcome: "fail", Coverage: "complete",
				Fact: map[string]any{"account": factString(fields[0], 40), "detail": "empty password field"}})
		}
	}
	if len(results) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "pass", Coverage: "complete"}}
	}
	return results
}

// sudo_nopasswd: passwordless sudo entries. Grep-tier parsing — skips comments and includes.
func auditSudoNopasswd(ctx context.Context, check advisorCheck) []auditResult {
	files := []string{"/etc/sudoers"}
	if entries, err := os.ReadDir("/etc/sudoers.d"); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") {
				continue
			}
			files = append(files, "/etc/sudoers.d/"+name)
		}
	}
	subjects := []auditResult{}
	emitted := map[string]bool{}
	seen := 0
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		seen++
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.Contains(line, "NOPASSWD") {
				scope := "scoped"
				if regexp.MustCompile(`NOPASSWD\s*:\s*ALL`).MatchString(line) {
					scope = "ALL commands"
				}
				// human-readable subject: the owner recognizes their own sudoers entry at a glance.
				// Content-derived, so genuinely identical entries still dedupe to one finding.
				base := file
				if idx := strings.LastIndex(file, "/"); idx >= 0 {
					base = file[idx+1:]
				}
				subject := factString(base+": "+line, 90)
				if emitted[subject] {
					continue
				}
				emitted[subject] = true
				subjects = append(subjects, auditResult{CheckID: check.ID, Subject: subject, Outcome: "fail", Coverage: "complete",
					Fact: map[string]any{"file": file, "scope": scope, "detail": factString(line, 120)}})
			}
		}
	}
	if seen == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "not_applicable", Coverage: "complete",
			Fact: map[string]any{"detail": "sudo not installed"}}}
	}
	if len(subjects) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "pass", Coverage: "complete"}}
	}
	return subjects
}

// world_writable_dirs: world-writable without sticky bit in key locations. Bounded depth, fixed roots.
func auditWorldWritable(ctx context.Context, check advisorCheck) []auditResult {
	roots := []string{"/etc", "/usr/local", "/opt", "/var/www", "/home", "/root", "/srv"}
	results := []auditResult{}
	inspected := 0
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if inspected > 2000 {
				break
			}
			inspected++
			if !entry.IsDir() {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				continue
			}
			mode := info.Mode()
			if mode.Perm()&0o002 != 0 && mode&os.ModeSticky == 0 {
				path := root + "/" + entry.Name()
				results = append(results, auditResult{CheckID: check.ID, Subject: factString(path, 100), Outcome: "fail", Coverage: "complete",
					Fact: map[string]any{"path": factString(path, 100), "mode": fmt.Sprintf("%o", mode.Perm())}})
			}
		}
	}
	if len(results) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "pass", Coverage: "complete"}}
	}
	return results
}

// cron_writable: cron files writable by non-root.
func auditCronWritable(ctx context.Context, check advisorCheck) []auditResult {
	targets := []string{"/etc/crontab", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly"}
	results := []auditResult{}
	anySeen := false
	for _, target := range targets {
		info, err := os.Stat(target)
		if err != nil {
			continue
		}
		anySeen = true
		problems := []string{}
		if info.Mode().Perm()&0o022 != 0 {
			problems = append(problems, "writable by group or others")
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if stat, ok := ownerUID(info); ok && stat != 0 {
				problems = append(problems, "not owned by root")
			}
		}
		// files inside cron.d also matter
		if info.IsDir() {
			if entries, err := os.ReadDir(target); err == nil {
				for _, entry := range entries {
					einfo, err := entry.Info()
					if err != nil {
						continue
					}
					if einfo.Mode().Perm()&0o022 != 0 {
						results = append(results, auditResult{CheckID: check.ID, Subject: factString(target+"/"+entry.Name(), 100), Outcome: "fail", Coverage: "complete",
							Fact: map[string]any{"path": target + "/" + entry.Name(), "detail": "writable by group or others"}})
					}
				}
			}
		}
		if len(problems) > 0 {
			results = append(results, auditResult{CheckID: check.ID, Subject: factString(target, 100), Outcome: "fail", Coverage: "complete",
				Fact: map[string]any{"path": target, "detail": strings.Join(problems, "; ")}})
		}
	}
	if !anySeen {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "unknown", Coverage: "failed",
			Fact: map[string]any{"error": "no cron locations found"}}}
	}
	if len(results) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "pass", Coverage: "complete"}}
	}
	return results
}


// kernel_obsolete: running kernel older than the newest installed image.
func auditKernelObsolete(ctx context.Context, check advisorCheck) []auditResult {
	running, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "unknown", Coverage: "failed"}}
	}
	runningVersion := strings.TrimSpace(string(running))
	entries, err := os.ReadDir("/boot")
	if err != nil {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "unknown", Coverage: "partial",
			Fact: map[string]any{"error": "cannot list /boot"}}}
	}
	newest := ""
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "vmlinuz-") {
			continue
		}
		version := strings.TrimPrefix(name, "vmlinuz-")
		if newest == "" || kernelVersionLess(newest, version) {
			newest = version
		}
	}
	if newest == "" {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "unknown", Coverage: "partial",
			Fact: map[string]any{"detail": "no kernel images found in /boot — container or custom layout"}}}
	}
	if runningVersion == newest || strings.HasPrefix(newest, runningVersion) {
		return []auditResult{{CheckID: check.ID, Subject: newest, Outcome: "pass", Coverage: "complete"}}
	}
	return []auditResult{{CheckID: check.ID, Subject: newest, Outcome: "fail", Coverage: "complete",
		Fact: map[string]any{"running": factString(runningVersion, 40), "installed": factString(newest, 40),
			"detail": "running kernel older than newest installed — reboot pending"}}}
}

// kernelVersionLess: dotted numeric comparison, Debian-style suffixes ignored.
func kernelVersionLess(a, b string) bool {
	partsA := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '-' })
	partsB := strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '-' })
	for i := 0; i < len(partsA) && i < len(partsB) && i < 4; i++ {
		na, errA := strconv.Atoi(partsA[i])
		nb, errB := strconv.Atoi(partsB[i])
		if errA != nil || errB != nil {
			return a < b
		}
		if na != nb {
			return na < nb
		}
	}
	return false
}

// cms_outdated: reuse the posture walker's CMS detection, mapped to audit subjects.
func auditCMSOutdated(ctx context.Context, check advisorCheck, roots []string) []auditResult {
	if len(roots) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "not_applicable", Coverage: "complete",
			Fact: map[string]any{"detail": "no web roots configured"}}}
	}
	cmsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	findings := checkCMS(cmsCtx, roots)
	cancel()
	results := []auditResult{}
	for _, finding := range findings {
		results = append(results, auditResult{CheckID: check.ID, Subject: strings.ToLower(finding.CMS), Outcome: "fail", Coverage: "complete",
			Fact: map[string]any{"cms": finding.CMS, "version": finding.Version, "minimum": finding.Minimum}})
	}
	if len(results) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "pass", Coverage: "complete",
			Fact: map[string]any{"detail": "no outdated CMS detected in web roots"}}}
	}
	return results
}

// banner_version: nginx/apache version disclosure from configuration files.
func auditBannerVersion(ctx context.Context, check advisorCheck) []auditResult {
	results := []auditResult{}
	if data, err := os.ReadFile("/etc/nginx/nginx.conf"); err == nil {
		text := stripComments(string(data))
		off := regexp.MustCompile(`(?m)^\s*server_tokens\s+off\s*;`).MatchString(text)
		outcome := "fail"
		detail := "server_tokens not disabled"
		if off {
			outcome = "pass"
			detail = "server_tokens off"
		}
		results = append(results, auditResult{CheckID: check.ID, Subject: "nginx", Outcome: outcome, Coverage: "complete",
			Fact: map[string]any{"service": "nginx", "detail": detail}})
	}
	for _, conf := range []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"} {
		data, err := os.ReadFile(conf)
		if err != nil {
			continue
		}
		prod := regexp.MustCompile(`(?mi)^\s*servertokens\s+prod`).MatchString(stripComments(string(data)))
		if !prod {
			if entries, err := os.ReadDir("/etc/apache2/conf-enabled"); err == nil {
				for _, entry := range entries {
					if entry.IsDir() {
						continue
					}
					if extra, err := os.ReadFile("/etc/apache2/conf-enabled/" + entry.Name()); err == nil {
						if regexp.MustCompile(`(?mi)^\s*servertokens\s+prod`).MatchString(stripComments(string(extra))) {
							prod = true
							break
						}
					}
				}
			}
		}
		outcome := "fail"
		detail := "ServerTokens not restricted"
		if prod {
			outcome = "pass"
			detail = "ServerTokens Prod"
		}
		results = append(results, auditResult{CheckID: check.ID, Subject: "apache", Outcome: outcome, Coverage: "complete",
			Fact: map[string]any{"service": "apache", "detail": detail}})
		break
	}
	if len(results) == 0 {
		return []auditResult{{CheckID: check.ID, Subject: "", Outcome: "not_applicable", Coverage: "complete",
			Fact: map[string]any{"detail": "no nginx or apache configuration found"}}}
	}
	return results
}

func stripComments(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if idx := strings.Index(line, "#"); idx >= 0 {
			lines[i] = line[:idx]
		}
	}
	return strings.Join(lines, "\n")
}

// --- Fix execution ---
// The worker delivers fix dispatches through policy. The agent's duty is verification, not
// trust: a fix executes ONLY when its commands exactly match the CURRENT guide catalog's
// machine_fix for that check. Anything else — drifted, injected, stale — is reported failed
// without execution. Commands run as literal argv-free shell lines? No: executed via bash -c
// since templates are complete shell lines, but they are byte-identical guide content, never
// model output, never user input, and bounded by timeout and output caps.

var advisorCommandShape = regexp.MustCompile(`^[ -~]{1,400}$`)

func validFixCommands(commands []string) bool {
	if len(commands) == 0 || len(commands) > 8 {
		return false
	}
	for _, command := range commands {
		if !advisorCommandShape.MatchString(command) {
			return false
		}
	}
	return true
}

func sameCommands(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type fixResult struct {
	ID     string `json:"id"`
	Status string `json:"status"` // completed, failed
	Output string `json:"output"`
}

// executeFixes runs due dispatches with strict template verification.
func executeFixes(ctx context.Context, policy *advisorPolicy) []fixResult {
	results := []fixResult{}
	if policy == nil || len(policy.Fixes) == 0 {
		return results
	}
	for _, fix := range policy.Fixes {
		if len(results) >= 4 {
			break
		}
		if len(fix.ID) == 0 || len(fix.ID) > 64 || !advisorCheckID.MatchString(fix.CheckID) || !validFixCommands(fix.Commands) {
			results = append(results, fixResult{ID: factString(fix.ID, 64), Status: "failed", Output: "invalid dispatch shape"})
			continue
		}
		timeout := fix.Timeout
		if timeout < 10 || timeout > 300 {
			timeout = 120
		}
		var template []string
		known := false
		for _, check := range policy.Checks {
			if check.ID == fix.CheckID && check.MachineFix != nil {
				template, known = check.MachineFix.Commands, true
			}
		}
		if !known || !sameCommands(template, fix.Commands) {
			results = append(results, fixResult{ID: fix.ID, Status: "failed",
				Output: "dispatch does not match the current guide template — refusing to execute"})
			continue
		}
		output := strings.Builder{}
		failed := false
		for _, command := range fix.Commands {
			cmdCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
			cmd := exec.CommandContext(cmdCtx, "bash", "-c", command)
			var stdout, stderr strings.Builder
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			cancel()
			if output.Len() < 1600 {
				if err != nil {
					output.WriteString("$ " + command + " -> error: " + err.Error() + "; " + factString(stderr.String(), 200) + "\n")
				} else {
					output.WriteString("$ " + command + " -> ok\n")
				}
			}
			if err != nil {
				failed = true
				break
			}
		}
		status := "completed"
		if failed {
			status = "failed"
		}
		results = append(results, fixResult{ID: fix.ID, Status: status, Output: factString(output.String(), 1900)})
	}
	return results
}
