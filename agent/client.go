package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var fingerprintPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

type client struct {
	base, token, host string
	allow             string
	http              *http.Client
	updater           bool
}

type indicator struct {
	IP          string `json:"ip"`
	Direction   string `json:"direction"`
	Fingerprint string `json:"fingerprint"`
	Source      string `json:"source"`
	TTL         int    `json:"ttl"`
}

func (c *client) request(ctx context.Context, method, path string, body []byte, delivery ...string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid control-plane request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("X-IronLine-Host", c.host)
	req.Header.Set("X-IronLine-WAF-Challenge", "1")
	if path == "/api/agent/policy" {
		req.Header.Set("X-IronLine-Shared-Threats", "1")
		if c.updater {
			req.Header.Set("X-IronLine-Updater", "1")
			req.Header.Set("X-IronLine-Version", agentVersion)
		}
	}
	req.Header.Set("X-IronLine-Hunter", "1")
	req.Header.Set("X-IronLine-Shared-AI", "1")
	req.Header.Set("X-IronLine-Allow", c.allow)
	if len(delivery) != 0 {
		req.Header.Set("X-IronLine-Delivery", delivery[0])
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("could not reach the control plane")
	}
	return res, nil
}

func (c *client) submit(ctx context.Context, data report) error {
	body, err := json.Marshal(data)
	if err != nil {
		return err
	}
	res, err := c.request(ctx, http.MethodPost, "/api/agent/telemetry", body)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 1024))
	if res.StatusCode != http.StatusAccepted && res.StatusCode != http.StatusOK {
		return fmt.Errorf("control plane returned HTTP %d", res.StatusCode)
	}
	return nil
}

func (c *client) investigate(ctx context.Context, delivery hunterDelivery) (bool, time.Duration) {
	res, err := c.request(ctx, http.MethodPost, "/api/agent/investigate", delivery.Body, delivery.ID)
	if err != nil {
		log.Printf("investigation upload failed: %v", err)
		return false, 0
	}
	defer res.Body.Close()
	var result struct {
		Accepted   bool `json:"accepted"`
		RetryAfter int  `json:"retry_after"`
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 1024)).Decode(&result)
	header, _ := strconv.Atoi(res.Header.Get("Retry-After"))
	if res.StatusCode != http.StatusAccepted {
		log.Printf("investigation upload failed: control plane returned HTTP %d", res.StatusCode)
	}
	return err == nil && res.StatusCode == http.StatusAccepted && result.Accepted,
		time.Duration(min(900, max(0, header, result.RetryAfter))) * time.Second
}

type networkRule struct {
	Prefix            netip.Prefix
	Action, Direction string
}

type remotePolicy struct {
	PollAfter      int
	Authorized     bool
	UpdateChannel  string
	UpdateVersion  string
	UpdateRevision string
	UpdateStatus   string
	Hunter         *hunterPolicy
	Mode           string
	Role           string
	Decoys         bool
	WAFMode        string
	Malware        string
	WAFExclusions  []string
	Indicators     []indicator
	Rules          []networkRule
	SharedSubnets  []netip.Prefix
	MalwareHashes  map[string]struct{}
	MalwareSafe    map[string]struct{}
	HunterBlocked  []string
	HunterOnly     []string
	Inventory      *inventoryPolicy
	Advisor        *advisorPolicy
}

func (c *client) policy(ctx context.Context) (remotePolicy, error) {
	res, err := c.request(ctx, http.MethodGet, "/api/agent/policy", nil)
	if err != nil {
		return remotePolicy{}, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusPaymentRequired || res.StatusCode == http.StatusConflict {
		return remotePolicy{Mode: "off"}, nil
	}
	if res.StatusCode != http.StatusOK {
		return remotePolicy{}, fmt.Errorf("control plane returned HTTP %d", res.StatusCode)
	}
	const maxBody = 128 * 1024
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return remotePolicy{}, errors.New("invalid policy size")
	}
	var policy struct {
		Hunter    *hunterPolicy  `json:"hunter"`
		Advisor   *advisorPolicy `json:"advisor"`
		Inventory *struct {
			Mode        string            `json:"mode"`
			BypassAllow bool              `json:"bypass_allow"`
			TCP         []json.RawMessage `json:"tcp"`
			UDP         []json.RawMessage `json:"udp"`
		} `json:"inventory"`
		Entitled       *bool       `json:"entitled"`
		UpdateChannel  string      `json:"update_channel"`
		UpdateVersion  string      `json:"update_version"`
		UpdateRevision string      `json:"update_revision"`
		UpdateStatus   string      `json:"update_status"`
		Mode           string      `json:"desired_mode"`
		Role           string      `json:"role"`
		Decoys         bool        `json:"decoy_ports"`
		WAFMode        string      `json:"waf_mode"`
		Malware        string      `json:"malware_scan"`
		WAFExclusions  []string    `json:"waf_exclusions"`
		Indicators     []indicator `json:"indicators"`
		SharedSubnets  []struct {
			CIDR      string `json:"cidr"`
			Direction string `json:"direction"`
			TTL       int    `json:"ttl"`
		} `json:"shared_subnets"`
		MalwareHashes []string `json:"malware_hashes"`
		PollAfter     int      `json:"poll_after"`
		MalwareSafe   []string `json:"malware_safe"`
		HunterBlocked []string `json:"hunter_blocked"`
		HunterOnly    []string `json:"hunter_only"`
		Rules         []struct {
			Kind, Action, Direction, Value string
		} `json:"custom_rules"`
	}
	if json.Unmarshal(body, &policy) != nil || policy.Entitled == nil || policy.Indicators == nil ||
		len(policy.Indicators) > 200 || len(policy.Rules) > 128 || len(policy.SharedSubnets) > 100 || len(policy.MalwareHashes) > 500 ||
		(!*policy.Entitled && (policy.Mode != "off" || len(policy.Indicators) != 0 || len(policy.Rules) != 0)) ||
		(policy.Mode == "off" && (len(policy.SharedSubnets) != 0 || len(policy.MalwareHashes) != 0)) {
		return remotePolicy{}, errors.New("invalid policy response")
	}
	if policy.Mode != "off" && policy.Mode != "monitor" && policy.Mode != "enforce" {
		return remotePolicy{}, errors.New("invalid firewall mode")
	}
	if policy.Role == "" {
		policy.Role = "general"
	}
	if policy.Role != "general" && policy.Role != "web" && policy.Role != "database" {
		return remotePolicy{}, errors.New("invalid server role")
	}
	pollAfter := policy.PollAfter
	if pollAfter < 10 || pollAfter > 120 {
		pollAfter = 10
	}
	result := remotePolicy{Mode: policy.Mode, Role: policy.Role, Decoys: policy.Decoys && policy.Mode != "off", Indicators: policy.Indicators,
		Authorized: *policy.Entitled, UpdateStatus: policy.UpdateStatus, PollAfter: pollAfter}
	if result.Authorized && result.Mode != "off" {
		result.UpdateChannel, result.UpdateVersion, result.UpdateRevision = policy.UpdateChannel, policy.UpdateVersion, policy.UpdateRevision
	}
	if inv := policy.Inventory; inv != nil && result.Mode != "off" {
		if (inv.Mode != "monitor" && inv.Mode != "enforce") || len(inv.TCP) > 512 || len(inv.UDP) > 512 {
			return remotePolicy{}, errors.New("invalid inventory policy")
		}
		tcp, errTCP := parsePortRanges(inv.TCP)
		udp, errUDP := parsePortRanges(inv.UDP)
		if errTCP != nil || errUDP != nil {
			return remotePolicy{}, errors.New("invalid inventory ports")
		}
		result.Inventory = &inventoryPolicy{Mode: inv.Mode, BypassAllow: inv.BypassAllow, TCP: tcp, UDP: udp}
	}
	if adv := policy.Advisor; adv != nil && result.Mode != "off" {
		if (adv.Mode != "report" && adv.Mode != "assist") || len(adv.Checks) > 100 || adv.GuideVersion < 1 {
			return remotePolicy{}, errors.New("invalid advisor policy")
		}
		clean := make([]advisorCheck, 0, len(adv.Checks))
		for _, check := range adv.Checks {
			if !advisorCheckID.MatchString(check.ID) || !advisorPrimitive.MatchString(check.Primitive) || len(check.Params) > 12 {
				return remotePolicy{}, errors.New("invalid advisor check")
			}
			if check.MachineFix != nil {
				if len(check.MachineFix.Commands) == 0 || len(check.MachineFix.Commands) > 8 {
					return remotePolicy{}, errors.New("invalid advisor machine fix")
				}
				validFix := true
				for _, command := range check.MachineFix.Commands {
					if len(command) == 0 || len(command) > 400 {
						validFix = false
					}
				}
				if !validFix {
					return remotePolicy{}, errors.New("invalid advisor machine fix")
				}
			}
			clean = append(clean, check)
		}
		result.Advisor = &advisorPolicy{Mode: adv.Mode, GuideVersion: adv.GuideVersion, Checks: clean, Fixes: adv.Fixes, Rescan: adv.Rescan}
	}
	if len(policy.MalwareSafe) > 100 || len(policy.HunterBlocked) > 200 || len(policy.HunterOnly) > 200 {
		return remotePolicy{}, errors.New("invalid exception or investigation block set")
	}
	result.MalwareSafe = make(map[string]struct{}, len(policy.MalwareSafe))
	for _, hash := range policy.MalwareSafe {
		if !fingerprintPattern.MatchString(hash) {
			return remotePolicy{}, errors.New("invalid malware exception")
		}
		result.MalwareSafe[hash] = struct{}{}
	}
	result.HunterBlocked = policy.HunterBlocked
	result.HunterOnly = policy.HunterOnly
	if h := policy.Hunter; h != nil {
		if h.DigestSeconds < 15 || h.DigestSeconds > 86400 || h.LearningSeconds < 0 || h.LearningSeconds > 30*86400 || h.MaxItems <= 0 || h.MaxItems > 256 ||
			h.MaxBytes <= 0 || h.MaxBytes > maxBody || h.BaselineVisitors <= 0 || h.BaselineVisitors > 128 ||
			len(h.Signatures) > 512 || result.Mode == "off" {
			return remotePolicy{}, errors.New("invalid investigation policy")
		}
		signatures := make(map[string]bool, len(h.Signatures))
		for _, sig := range h.Signatures {
			if !fingerprintPattern.MatchString(sig.ID) || len(sig.Literal) == 0 || len(sig.Literal) > 256 ||
				signatures[sig.ID] || (sig.Field != "route" && sig.Field != "parameter_name" && sig.Field != "user_agent") {
				return remotePolicy{}, errors.New("invalid learned indicator")
			}
			signatures[sig.ID] = true
		}
		if len(h.Conditions) > len(h.Signatures) {
			return remotePolicy{}, errors.New("too many learned conditions")
		}
		for id := range h.Conditions {
			if !signatures[id] {
				return remotePolicy{}, errors.New("invalid learned condition")
			}
		}
		slices.SortFunc(h.Signatures, func(a, b hunterSignature) int { return strings.Compare(a.ID, b.ID) })
		result.Hunter = h
	}
	if policy.WAFMode == "" {
		policy.WAFMode = "off"
	}
	if policy.WAFMode != "off" && !activeWAF(policy.WAFMode) || len(policy.WAFExclusions) > 24 {
		return remotePolicy{}, errors.New("invalid WAF policy")
	}
	for _, prefix := range policy.WAFExclusions {
		if !validWAFPrefix(prefix) {
			return remotePolicy{}, errors.New("invalid WAF exclusion")
		}
	}
	result.WAFMode, result.WAFExclusions = policy.WAFMode, policy.WAFExclusions
	if policy.Malware == "" {
		policy.Malware = "off"
	}
	switch policy.Malware {
	case "off", "monitor", "quarantine":
		result.Malware = policy.Malware
	default:
		return remotePolicy{}, errors.New("invalid malware scanner policy")
	}
	for _, item := range policy.Rules {
		if item.Kind == "country" || item.Kind == "asn" {
			continue
		}
		prefix, err := netip.ParsePrefix(item.Value)
		if item.Kind != "ip" || err != nil || prefix != prefix.Masked() ||
			(item.Action != "allow" && item.Action != "deny") ||
			(item.Direction != "in" && item.Direction != "out" && item.Direction != "both") {
			return remotePolicy{}, errors.New("invalid policy network rule")
		}
		result.Rules = append(result.Rules, networkRule{prefix, item.Action, item.Direction})
	}
	for _, row := range policy.SharedSubnets {
		prefix, err := netip.ParsePrefix(row.CIDR)
		if err != nil || !prefix.Addr().Is4() || !public(prefix.Addr()) || prefix.Bits() != 24 || prefix != prefix.Masked() ||
			row.Direction != "in" || row.TTL <= 0 || row.TTL > 30*86400 {
			return remotePolicy{}, errors.New("invalid shared subnet")
		}
		result.SharedSubnets = append(result.SharedSubnets, prefix)
	}
	if len(policy.MalwareHashes) != 0 {
		result.MalwareHashes = make(map[string]struct{}, len(policy.MalwareHashes))
	}
	for _, hash := range policy.MalwareHashes {
		if !hashPattern.MatchString(hash) {
			return remotePolicy{}, errors.New("invalid shared malware hash")
		}
		result.MalwareHashes[hash] = struct{}{}
	}
	for _, row := range policy.Indicators {
		ip, err := netip.ParseAddr(row.IP)
		if err != nil || !public(ip) || row.TTL <= 0 || row.TTL > 1800 || !fingerprintPattern.MatchString(row.Fingerprint) ||
			(row.Direction != "in" && row.Direction != "out") || (row.Source != "account" && (row.Source != "shared" || row.Direction != "in")) {
			return remotePolicy{}, errors.New("invalid policy indicator")
		}
	}
	return result, nil
}

type block struct {
	IP        netip.Addr
	Direction string
	TTL       int
}

func filterPolicy(indicators []indicator, allow []netip.Prefix, controls []netip.Addr, elapsed time.Duration) []block {
	remaining := int(elapsed/time.Second) + 1
	seen := map[bucketKey]bool{}
	list := make([]block, 0, len(indicators))
	control := make(map[netip.Addr]bool, len(controls))
	for _, ip := range controls {
		control[ip.Unmap()] = true
	}
	for _, row := range indicators {
		ip, _ := netip.ParseAddr(row.IP)
		key := bucketKey{ip, row.Direction}
		if seen[key] || row.TTL <= remaining || inPrefixes(ip, allow) || control[ip] {
			continue
		}
		seen[key] = true
		list = append(list, block{ip, row.Direction, row.TTL - remaining})
	}
	return list
}
