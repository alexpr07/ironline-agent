package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var machinePattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

const agentVersion = "0.7.1"

func hostIdentity(raw, token string) (string, error) {
	id := strings.TrimSpace(raw)
	if !machinePattern.MatchString(id) || id == strings.Repeat("0", 32) {
		return "", errors.New("valid /etc/machine-id is required")
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte("ironline-host-v1:"+token+":"+id))), nil
}

type config struct {
	origin                     *url.URL
	token, host                string
	enforce                    bool
	bootClamp                  bool
	allow                      []netip.Prefix
	wafListen                  string
	wafGroup                   string
	scanPaths, integrityPaths  []string
	siteRoots                  map[string]string
	criticalWatch, systemWatch bool
	localMoveDestination       bool
}

func loadConfig() (config, error) {
	origin, err := url.Parse(os.Getenv("IRONLINE_URL"))
	if err != nil || origin.Hostname() == "" || origin.User != nil || (origin.Path != "" && origin.Path != "/") ||
		origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" ||
		(origin.Scheme != "https" && !(origin.Scheme == "http" && origin.Hostname() == "127.0.0.1")) {
		return config{}, errors.New("IRONLINE_URL must be an HTTPS origin (HTTP only for 127.0.0.1)")
	}
	origin.Path = ""
	path := os.Getenv("IRONLINE_TOKEN_FILE")
	if path == "" {
		path = filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "agent-token")
		if os.Getenv("CREDENTIALS_DIRECTORY") == "" {
			path = "/etc/ironline/token"
		}
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128 || info.Mode().Perm()&0077 != 0 {
		return config{}, errors.New("agent token must be a private regular file")
	}
	raw, err := os.ReadFile(path)
	key := strings.TrimSpace(string(raw))
	if err != nil || !tokenPattern.MatchString(key) {
		return config{}, errors.New("agent token missing or invalid")
	}
	id, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return config{}, errors.New("read /etc/machine-id before starting IronLine")
	}
	host, err := hostIdentity(string(id), key)
	if err != nil {
		return config{}, err
	}
	cfg := config{origin: origin, token: key, host: host}
	cfg.scanPaths, err = scanRoots(os.Getenv("IRONLINE_SCAN_PATHS"))
	if err != nil {
		return config{}, err
	}
	cfg.integrityPaths, err = integrityRoots(os.Getenv("IRONLINE_INTEGRITY_PATHS"))
	if err != nil {
		return config{}, err
	}
	cfg.siteRoots, err = siteRoots(os.Getenv("IRONLINE_SITE_ROOTS"))
	if err != nil {
		return config{}, err
	}
	cfg.criticalWatch = os.Getenv("IRONLINE_CRITICAL_WATCH") != "off"
	cfg.systemWatch = os.Getenv("IRONLINE_SYSTEM_WATCH") == "on"
	cfg.localMoveDestination = os.Getenv("IRONLINE_LOCAL_MOVE_DESTINATION") == "on"
	cfg.wafListen = os.Getenv("IRONLINE_WAF_LISTEN")
	if cfg.wafListen == "" {
		cfg.wafListen = "/run/ironline/waf.sock"
	}
	if !validWAFListen(cfg.wafListen) {
		return config{}, errors.New("IRONLINE_WAF_LISTEN must be a socket under /run/ironline/ or a literal loopback address and port")
	}
	cfg.wafGroup = os.Getenv("IRONLINE_WAF_GROUP")
	if cfg.wafGroup == "" {
		cfg.wafGroup = "www-data"
	}
	for _, entry := range strings.FieldsFunc(os.Getenv("IRONLINE_ALLOW"), func(r rune) bool { return r == ',' || r == ' ' }) {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			addr, addrErr := netip.ParseAddr(entry)
			if addrErr != nil || addr.Zone() != "" {
				return config{}, errors.New("invalid IP or CIDR in IRONLINE_ALLOW")
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		cfg.allow = append(cfg.allow, prefix.Masked())
	}
	if os.Getenv("IRONLINE_BOOT_MODE") == "monitor" {
		if raw, readErr := os.ReadFile("/proc/uptime"); readErr == nil {
			if fields := strings.Fields(string(raw)); len(fields) != 0 {
				if seconds, parseErr := strconv.ParseFloat(fields[0], 64); parseErr == nil && seconds < 600 {
					cfg.bootClamp = true
				}
			}
		}
	}
	return cfg, nil
}

func run(ctx context.Context, cfg config) error {
	if cfg.bootClamp {
		log.Print("enforce suspended after recent system boot (IRONLINE_BOOT_MODE=monitor); restart the service to engage enforcement")
	}
	health := &healthClock{started: time.Now().UnixNano()}
	firewall := newNFT()
	if err := firewall.cleanup(ctx); err != nil {
		return err
	}
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if err := firewall.cleanup(shutdown); err != nil {
			log.Printf("could not remove IronLine table: %v", err)
		}
	}()
	allowlist := make([]string, 0, len(cfg.allow))
	for _, prefix := range cfg.allow {
		allowlist = append(allowlist, prefix.String())
	}
	if len(allowlist) == 0 {
		allowlist = append(allowlist, "none")
	}
	api := &client{
		base: cfg.origin.String(), token: cfg.token, host: cfg.host, allow: strings.Join(allowlist, ","),
		http: &http.Client{Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}, Transport: &http.Transport{ForceAttemptHTTP2: true}},
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", "-k", "-f", "-n", "0", "-o", "cat", "--no-pager", "--quiet")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	samples := make(chan sample, 256)
	go func() {
		scanner := bufio.NewScanner(pipe)
		for scanner.Scan() {
			if record, ok := parseSample(scanner.Text()); ok {
				select {
				case samples <- record:
				case <-ctx.Done():
					break
				}
			}
		}
		scanErr := scanner.Err()
		waitErr := cmd.Wait()
		done <- errors.Join(scanErr, waitErr)
	}()

	reports := make(chan report, 1)
	guard := newGuard(cfg)
	files := make(chan fileFinding, 16)
	postures := make(chan securityPosture, 1)
	auditReports := make(chan *auditReport, 1)
	fixResults := make(chan fixResult, 4)
	access := &wafLog{}
	hunter := &hunterState{siteRoots: cfg.siteRoots}
	hunterPath := filepath.Join(filepath.Dir(quarantineDir), "hunter.json")
	hunter.load(hunterPath, time.Now())
	enrollment := fmt.Sprintf("%x", sha256.Sum256([]byte(api.base+"\x00"+api.token+"\x00"+api.host)))
	hunter.bindEnrollment(enrollment)
	integrity := loadIntegrity(filepath.Join(agentState, "integrity.json"), enrollment, cfg.integrityPaths)
	var system *integrityState
	if cfg.systemWatch {
		system = loadIntegrity(filepath.Join(agentState, "system-integrity.json"), enrollment, systemIntegrityRoots)
		system.optionalParents = true
	}
	critical := startCriticalWatch(ctx, cfg.criticalWatch, cfg.localMoveDestination, enrollment, guard.current)
	panel := detectPanel(func(path string) bool { info, err := os.Stat(path); return err == nil && info.Mode().IsRegular() })
	for _, state := range []*integrityState{integrity, system} {
		if state != nil && len(state.roots) > 0 {
			go state.watch(ctx, guard.current)
		}
	}
	hunterDone := make(chan struct{})
	go func() {
		defer close(hunterDone)
		hunter.persist(ctx, hunterPath)
	}()
	go watchHunterFiles(ctx, cfg.scanPaths, guard.current, hunter)
	go watchMalware(ctx, cfg.scanPaths, guard.current, files, &health.scan)
	go watchPosture(ctx, cfg.scanPaths, postures)
	go watchAdvisor(ctx, filepath.Join(agentState, "advisor.json"),
		func() *advisorPolicy { return guard.current().advisor },
		func() []listeningPort { ports, _ := snapshotListeners("/proc", os.Readlink); return ports },
		cfg.scanPaths,
		agentVersion, auditReports, fixResults)
	go func() {
		var findings []fileFinding
		var posture *securityPosture
		var pendingAudit *auditReport
		pendingFixes := []fixResult{}
		var submittedAuditUUID string
		wafPending := make(map[string]wafPendingEvent)
		var listenerTrack listenerTracker
		for {
			select {
			case <-ctx.Done():
				return
			case snapshot := <-postures:
				posture = &snapshot
			case scanReport := <-auditReports:
				pendingAudit = scanReport
			case fixResult := <-fixResults:
				if len(pendingFixes) < 4 {
					pendingFixes = append(pendingFixes, fixResult)
				}
			case first := <-files:
				match := slices.IndexFunc(findings, func(item fileFinding) bool { return item.Path == first.Path && item.Hash == first.Hash })
				if match >= 0 {
					findings[match].Quarantined = findings[match].Quarantined || first.Quarantined
				} else if len(findings) < 16 {
					findings = append(findings, first)
				}
			case data := <-reports:
				p := guard.current()
				var criticalCount, systemCount int
				if data.Mode != "off" {
					data.WAFStatus = access.late(wafPending, time.Now())
					if p.mode != "off" {
						data.Integrity, criticalCount, systemCount = batchIntegrity(critical.pending(), system, integrity)
					}
					if p.hunter != nil {
						data.HunterFeedback = hunter.pendingFeedback()
					}
					if listeners, truncated := snapshotListeners("/proc", os.Readlink); listeners != nil {
						reported, confirmed := listenerTrack.observe(listeners)
						data.Listeners, data.ListenersTruncated = &reported, truncated
						if p.hunter != nil && !truncated {
							for _, port := range confirmed {
								process := hunterText(port.Comm, 64)
								if process == "" {
									process = "unknown"
								}
								hunter.add(hunterItem{"type": "listener", "protocol": port.Proto, "port": port.Port, "process": process}, netip.Addr{}, time.Now())
							}
						}
					}

					if pendingAudit != nil && pendingAudit.ScanUUID != submittedAuditUUID {
						data.Audit = pendingAudit
					}
					if len(pendingFixes) > 0 {
						data.FixResults = pendingFixes
					}
					data.Posture = posture
					if malwareMode(guard.current()) != "off" {
						data.Malware = findings[:min(len(findings), 6)]
					}
				} else {
					clear(wafPending)
					listenerTrack.reset()
				}
				data.Health = &runtimeHealth{agentVersion, stamp(health.policy.Load()), stamp(health.scan.Load()), stamp(access.matched.Load()), panel}
				if err := api.submit(ctx, data); err != nil {
					if ctx.Err() == nil {
						log.Printf("sample upload failed: %v", err)
					}
				} else {
					if data.Audit != nil {
						submittedAuditUUID = data.Audit.ScanUUID
					}
					if data.FixResults != nil {
						pendingFixes = []fixResult{}
					}
					if err := critical.acknowledge(data.Integrity[:criticalCount]); err != nil {
						log.Print("could not persist critical directory acknowledgement")
					}
					if err := system.acknowledge(data.Integrity[criticalCount : criticalCount+systemCount]); err != nil {
						log.Print("could not persist system integrity acknowledgement")
					}
					if err := integrity.acknowledge(data.Integrity[criticalCount+systemCount:]); err != nil {
						log.Print("could not persist integrity acknowledgement")
					}
					hunter.acknowledge(data.HunterFeedback)
					for _, row := range data.WAFStatus {
						delete(wafPending, row.ID)
					}
					record := func(hit *wafEvidence, ip netip.Addr) {
						if hit != nil && hit.EventID != "" && (hit.Access == nil || !hit.Access.Linked) && len(wafPending) < 256 {
							wafPending[hit.EventID] = wafPendingEvent{hit.At, ip}
						}
					}
					for _, event := range data.Events {
						record(event.WAF, event.IP)
						for _, extra := range event.WAFMore {
							record(extra, event.IP)
						}
					}
					findings = findings[len(data.Malware):]
					if data.Posture != nil {
						posture = nil
					}
				}
				now := time.Now()
				if hunter.prunePending(now, false) {
					hunter.save(hunterPath, now)
				}
				if p.mode != "off" && p.hunter != nil && now.Before(p.wafUntil) {
					staged := hunter.investigation(p, now) != nil
					saved := staged && hunter.save(hunterPath, now)
					latest := guard.current()
					if delivery, ok := hunter.nextDelivery(now); ok && latest.mode != "off" && latest.hunter != nil && now.Before(latest.wafUntil) {
						if !saved && !hunter.save(hunterPath, now) {
							log.Print("investigation upload deferred: could not persist pending delivery")
							continue
						}
						current, stillPending := hunter.nextDelivery(time.Now())
						if !stillPending || current.ID != delivery.ID {
							continue
						}
						accepted, retry := api.investigate(ctx, delivery)
						hunter.delivered(delivery.ID, time.Now(), accepted, retry)
						hunter.save(hunterPath, time.Now())
					}
				}
			}
		}
	}()
	syncDone := make(chan struct{})
	fastDone := make(chan struct{})
	sightings := make(chan sighting, 128)
	flows := make(chan socketTuple, 128)
	fastJobs := make(chan fastJob, 32)
	go tailLogs(ctx, guard.current, sightings, access, hunter)
	go watchProcesses(ctx, flows, sightings, guard.current)
	go serveDecoys(ctx, guard, sightings)
	go serveWAF(ctx, cfg, guard, sightings, hunter)
	go func() {
		defer close(syncDone)
		poll(ctx, api, firewall, cfg, guard, hunter, hunterPath, health)
	}()
	go func() {
		defer close(fastDone)
		for {
			select {
			case <-ctx.Done():
				return
			case job := <-fastJobs:
				guard.fastBlock(ctx, firewall, job)
			}
		}
	}()
	defer func() { cancel(); <-syncDone; <-fastDone; <-hunterDone }()

	bucket := newBucket()
	tracker := make(defenseTracker)
	var events []defenseEvent
	wafBudget := 24
	observe := func(hit sighting, current profile) {
		if hit.activity != nil {
			if current.mode != "off" && current.hunter != nil && !current.allows(hit.event.IP, "out") {
				hunter.add(hit.activity, netip.Addr{}, time.Now())
			}
			return
		}
		if !current.accepts(hit.event) {
			return
		}
		now := time.Now()
		event, fast, ok := tracker.observe(hit, now)
		if hit.event.WAF != nil {
			events = collectWAF(events, hit.event, &wafBudget)
		} else if ok && len(events) < 24 {
			events = append(events, event)
		}
		if ok && fast && current.mode == "enforce" {
			select {
			case fastJobs <- fastJob{event, now}:
			default:
			}
		}
	}
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("kernel journal stream ended: %v", err)
		case item := <-samples:
			current := guard.current()
			if current.mode != "off" {
				bucket.add(item, cfg.allow)
				if hit, ok := dbSighting(current, item); ok {
					observe(hit, current)
				}
				if hit, ok := smtpSighting(item); ok {
					observe(hit, current)
				}
				if tuple, ok := procCandidate(item); ok && !current.allows(item.ip, item.direction) {
					select {
					case flows <- tuple:
					default:
					}
				}
			}
		case hit := <-sightings:
			observe(hit, guard.current())
		case <-tick.C:
			actual := guard.current().mode
			if actual == "off" {
				bucket = newBucket()
				events = nil
				clear(tracker)
			}
			data := bucket.report(actual)
			data.Events = events
			for i := range data.Events {
				enrich := func(hit *wafEvidence) *wafEvidence {
					context := *hit
					context.Access = access.correlate(data.Events[i].IP, context)
					return &context
				}
				if hit := data.Events[i].WAF; hit != nil {
					data.Events[i].WAF = enrich(hit)
					for j, extra := range data.Events[i].WAFMore {
						data.Events[i].WAFMore[j] = enrich(extra)
					}
				}
			}
			select {
			case reports <- data:
			default:
				log.Print("sample upload queue full; dropped stale window")
			}
			bucket = newBucket()
			wafBudget = 24
			events = nil
		}
	}
}

type firewallState struct {
	mode      string
	rules     []networkRule
	rebuild   bool
	local     map[bucketKey]localBlock
	inventory string
}

func (s *firewallState) apply(ctx context.Context, firewall nft, cfg config, policy remotePolicy, controls []netip.Addr, elapsed time.Duration) error {
	if policy.Mode == "enforce" && len(cfg.allow) == 0 {
		policy.Mode = "monitor"
	}
	if policy.Mode == "enforce" && cfg.bootClamp {
		policy.Mode = "monitor"
	}
	if policy.Mode == "off" {
		if s.mode != "off" {
			if err := firewall.cleanup(ctx); err != nil {
				return err
			}
		}
		s.mode, s.rules, s.rebuild, s.local, s.inventory = "off", nil, false, nil, ""
		return nil
	}
	inventory := policy.Inventory
	if inventory != nil && policy.Decoys {
		inventory = withDecoys(inventory, decoyPorts)
	}
	invKey := inventoryKey(inventory)
	var custom []networkRule
	if policy.Mode == "enforce" {
		custom = append(custom, policy.Rules...)
		custom = append(custom, subnetRules(policy, cfg.allow, controls)...)
		for _, ip := range controls {
			ip = ip.Unmap()
			custom = append(custom, networkRule{netip.PrefixFrom(ip, ip.BitLen()), "allow", "out"})
		}
		slices.SortFunc(custom, func(a, b networkRule) int {
			return strings.Compare(a.Action+a.Direction+a.Prefix.String(), b.Action+b.Direction+b.Prefix.String())
		})
	}
	if s.mode != policy.Mode || s.rebuild || s.inventory != invKey || !slices.Equal(s.rules, custom) {
		cfg.enforce = policy.Mode == "enforce"
		if err := firewall.setup(ctx, cfg, inventory, custom...); err != nil {
			return err
		}
		s.mode, s.rules, s.rebuild, s.inventory = policy.Mode, custom, false, invKey
	}
	if policy.Mode == "enforce" {
		rows := filterPolicy(policy.Indicators, cfg.allow, controls, elapsed)
		current := policyProfile(s.mode, cfg, policy, controls, time.Now().Add(leaseDuration(policy)))
		rows = s.mergeLocal(rows, current, time.Now())
		if err := firewall.replace(ctx, rows); err != nil {
			s.rebuild = true
			return err
		}
	} else {
		s.local = nil
	}
	return nil
}

func (s *firewallState) mergeLocal(rows []block, current profile, now time.Time) []block {
	index := make(map[bucketKey]int, len(rows))
	for i, row := range rows {
		index[bucketKey{row.IP, row.Direction}] = i
	}
	for key, entry := range s.local {
		ttl := int(entry.expires.Sub(now) / time.Second)
		if ttl <= 0 || !current.accepts(entry.event) {
			delete(s.local, key)
			continue
		}
		if i, ok := index[key]; ok {
			rows[i].TTL = max(rows[i].TTL, ttl)
		} else {
			rows = append(rows, block{key.ip, key.direction, ttl})
		}
	}
	return rows
}

func suppressLearningIPs(policy *remotePolicy) {
	policy.Indicators = slices.DeleteFunc(policy.Indicators, func(row indicator) bool {
		return row.Direction == "in" && slices.Contains(policy.HunterOnly, row.IP)
	})
	policy.HunterBlocked = slices.DeleteFunc(policy.HunterBlocked, func(ip string) bool {
		return slices.Contains(policy.HunterOnly, ip)
	})
}

func poll(ctx context.Context, api *client, firewall nft, cfg config, guard *defenseGuard, hunter *hunterState, hunterPath string, health *healthClock) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var next time.Time
	interval := 10 * time.Second
	lastMode := "off"
	for {
		started := time.Now()
		if guard.state.mode == "enforce" && !started.Before(guard.lease) {
			if err := guard.sync(ctx, firewall, cfg, remotePolicy{Mode: "off"}, nil, started); err != nil && ctx.Err() == nil {
				log.Printf("expired policy cleanup failed: %v", err)
			}
		}
		if !started.Before(next) {
			next = started.Add(interval)
			deadline := started.Add(interval - time.Second)
			if guard.state.mode == "enforce" && guard.lease.Before(deadline) {
				deadline = guard.lease
			}
			request, cancel := context.WithDeadline(ctx, deadline)
			policy, err := api.policy(request)
			if err == nil {
				if policy.Mode == "off" || policy.Hunter == nil {
					if hunter.prunePending(started, true) {
						hunter.save(hunterPath, started)
					}
				} else if hunter.learning(policy.Hunter, started) {
					suppressLearningIPs(&policy)
				}
			}
			var controls []netip.Addr
			if err == nil && (policy.Mode == "enforce" && len(cfg.allow) != 0 ||
				policy.Mode != "off" && (policy.Role == "database" || policy.WAFMode == "enforce")) {
				controls, err = net.DefaultResolver.LookupNetIP(request, "ip", cfg.origin.Hostname())
			}
			if err == nil && policy.Mode == "enforce" && len(cfg.allow) == 0 && lastMode != "monitor" {
				log.Print("enforce requested but IRONLINE_ALLOW is empty; staying in monitor mode")
			}
			if err == nil {
				interval = time.Duration(policy.PollAfter) * time.Second
				if interval < 10*time.Second || interval > 120*time.Second {
					interval = 10 * time.Second
				}
				err = guard.sync(request, firewall, cfg, policy, controls, started)
				if err == nil && policy.Authorized {
					health.policySynced(time.Now())
				}
			}
			cancel()
			if err != nil && ctx.Err() == nil {
				log.Printf("policy sync failed: %v", err)
			}
		}
		if current := guard.current().mode; current != lastMode {
			lastMode = current
			log.Printf("firewall mode: %s", current)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("IronLine agent " + agentVersion)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--print-sample" {
		if err := json.NewEncoder(os.Stdout).Encode(exampleReport()); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--restore" {
		if err := restoreFile(quarantineDir, os.Args[2]); err != nil {
			log.Fatal(err)
		}
		fmt.Println("Quarantined file restored.")
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--remove-rules" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if err := newNFT().cleanup(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	if len(os.Args) == 2 && os.Args[1] == "--update" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if err := runUpdate(ctx, cfg); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--update-opt-out" {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := updaterClient(cfg).updateOptOut(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg); err != nil {
		log.Fatal(err)
	}
}
