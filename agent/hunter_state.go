package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const hunterHistory = 7 * 24 * time.Hour
const hunterLoginHistory = 30 * 24 * time.Hour
const hunterDeliveryTTL = 15 * time.Minute

type hunterDelivery struct {
	ID               string
	Body             json.RawMessage
	Keys             map[string]time.Time
	Created, RetryAt time.Time
	Attempts         int
}

func (h *hunterState) bindEnrollment(value string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.enrollment == "" {
		clear(h.rows[:])
		h.next = 0
	}
	if h.enrollment != "" && h.enrollment != value {
		clear(h.behavior)
		h.pending, h.reviewed, h.aged = nil, nil, nil
		h.ready, h.lastSubmit, h.saturated = time.Time{}, time.Time{}, time.Time{}
		h.baseline, h.visitors, h.logins, h.pendingWeb = nil, nil, nil, nil
		clear(h.rows[:])
		h.next = 0
	}
	h.enrollment = value
}

func (h *hunterState) prunePending(now time.Time, disabled bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	before := len(h.pending)
	if h.aged == nil {
		h.aged = make(map[string]time.Time)
	}
	for len(h.pending) != 0 && (disabled || now.Sub(h.pending[0].Created) >= hunterDeliveryTTL) {
		for key, at := range h.pending[0].Keys {
			h.aged[key] = at
		}
		h.pending = h.pending[1:]
	}
	if disabled {
		h.lastSubmit = time.Time{}
		clear(h.rows[:])
		clear(h.pendingWeb)
		h.next = 0
	}
	return before != len(h.pending)
}

func (h *hunterState) learning(policy *hunterPolicy, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return policy != nil && (h.ready.IsZero() ||
		now.Sub(h.ready) < time.Duration(max(policy.DigestSeconds, policy.LearningSeconds))*time.Second)
}

func (h *hunterState) nextDelivery(now time.Time) (hunterDelivery, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.pending) == 0 || now.Before(h.pending[0].RetryAt) {
		return hunterDelivery{}, false
	}
	return h.pending[0], true
}

func (h *hunterState) delivered(id string, now time.Time, accepted bool, retry time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.pending) == 0 || h.pending[0].ID != id {
		return
	}
	head := &h.pending[0]
	if !accepted {
		head.Attempts++
		head.RetryAt = now.Add(max(retry, 15*time.Second<<min(head.Attempts-1, 4)))
		return
	}
	if h.reviewed == nil {
		h.reviewed = make(map[string]time.Time)
	}
	for key, seen := range head.Keys {
		h.reviewed[key] = seen
	}
	h.pending = h.pending[1:]
}

type hunterDiskRow struct {
	Item hunterItem
	IP   netip.Addr
	At   time.Time
}

type hunterDiskBaseline struct {
	Key hunterWebKey
	At  time.Time
}

type hunterDisk struct {
	Enrollment       string
	Pending          []hunterDelivery
	Reviewed         map[string]time.Time
	Aged             map[string]time.Time
	Rows             []hunterDiskRow
	Baseline         []hunterDiskBaseline
	Visitors         map[netip.Addr]hunterVisitor
	Logins           map[string]time.Time
	Ready, Saturated time.Time
}

func (h *hunterState) loginSeen(ip netip.Addr, account string, now time.Time) (bool, bool) {
	bits := 64
	if ip.Is4() {
		bits = 24
	}
	network := netip.PrefixFrom(ip, bits).Masked()
	accountKey := fmt.Sprintf("%x", sha256.Sum256([]byte(account)))
	key, group := accountKey+":"+ip.String(), accountKey+":"+network.String()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.logins == nil {
		h.logins = make(map[string]time.Time)
	}
	seen, seenNetwork := now.Sub(h.logins[key]) < hunterLoginHistory, now.Sub(h.logins[group]) < hunterLoginHistory
	if len(h.logins) < 4096 || !h.logins[key].IsZero() {
		h.logins[key], h.logins[group] = now, now
	}
	return seen, seenNetwork
}

func (h *hunterState) snapshot(now time.Time) hunterDisk {
	h.mu.Lock()
	defer h.mu.Unlock()
	disk := hunterDisk{Ready: h.ready, Saturated: h.saturated, Logins: make(map[string]time.Time),
		Enrollment: h.enrollment, Pending: append([]hunterDelivery(nil), h.pending...),
		Reviewed: make(map[string]time.Time), Aged: make(map[string]time.Time)}
	keys := make(map[string]bool)
	for i := range h.rows {
		row := h.rows[(h.next+i)%len(h.rows)]
		if row.item != nil && now.Sub(row.at) <= hunterHistory {
			disk.Rows = append(disk.Rows, hunterDiskRow{row.item, row.ip, row.at})
			keys[hunterGroupKey(row)] = true
		}
	}
	for key, at := range h.reviewed {
		if keys[key] {
			disk.Reviewed[key] = at
		} else {
			delete(h.reviewed, key)
		}
	}
	for key, at := range h.aged {
		if keys[key] {
			disk.Aged[key] = at
		} else {
			delete(h.aged, key)
		}
	}
	for key, at := range h.baseline {
		if now.Sub(at) <= 24*time.Hour {
			disk.Baseline = append(disk.Baseline, hunterDiskBaseline{key, at})
		} else {
			delete(h.baseline, key)
		}
	}
	disk.Visitors = make(map[netip.Addr]hunterVisitor, len(h.visitors))
	for ip, visitor := range h.visitors {
		if now.Sub(visitor.Last) <= hunterHistory {
			disk.Visitors[ip] = visitor
		}
	}
	for key, last := range h.logins {
		if now.Sub(last) <= hunterLoginHistory {
			disk.Logins[key] = last
		} else {
			delete(h.logins, key)
		}
	}
	return disk
}

func (h *hunterState) save(path string, now time.Time) bool {
	h.saveMu.Lock()
	defer h.saveMu.Unlock()
	disk := h.snapshot(now)
	file, err := os.CreateTemp(filepath.Dir(path), ".hunter-*")
	if err != nil {
		return false
	}
	defer os.Remove(file.Name())
	encoder := json.NewEncoder(file)
	encoder.SetEscapeHTML(false)
	err = encoder.Encode(disk)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return err == nil && os.Rename(file.Name(), path) == nil
}

func (h *hunterState) load(path string, now time.Time) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()
	var disk hunterDisk
	dec := json.NewDecoder(io.LimitReader(file, 128<<20))
	dec.UseNumber()
	if dec.Decode(&disk) != nil || len(disk.Rows) > len(h.rows) || len(disk.Baseline) > 16384 ||
		len(disk.Logins) > 4098 || len(disk.Visitors) > 4096 {
		return
	}
	h.ready, h.saturated, h.logins, h.visitors = disk.Ready, disk.Saturated, disk.Logins, disk.Visitors
	h.enrollment, h.reviewed, h.aged = disk.Enrollment, disk.Reviewed, disk.Aged
	if len(disk.Pending) <= 8 && disk.Enrollment != "" {
		for _, row := range disk.Pending {
			if row.ID != "" && len(row.Body) <= 16<<10 {
				h.pending = append(h.pending, row)
			}
		}
	}
	h.prunePending(now, false)
	h.baseline = make(map[hunterWebKey]time.Time)
	for _, row := range disk.Baseline {
		if now.Sub(row.At) <= 24*time.Hour {
			h.baseline[row.Key] = row.At
		}
	}
	for _, row := range disk.Rows {
		if row.Item == nil || now.Sub(row.At) > hunterHistory {
			continue
		}
		for key, value := range row.Item {
			switch v := value.(type) {
			case json.Number:
				if n, err := v.Int64(); err == nil {
					row.Item[key] = int(n)
				}
			case []any:
				if key == "params" {
					names := make([]string, 0, len(v))
					for _, field := range v {
						if name, ok := field.(string); ok && !strings.ContainsRune(name, 0) {
							names = append(names, name)
						}
					}
					row.Item[key] = names
				}
			}
		}
		if row.Item["type"] == "web" {
			if _, ok := row.Item["params"].([]string); !ok {
				continue
			}
		}
		h.rows[h.next] = hunterObservation{row.Item, row.IP, row.At}
		h.next = (h.next + 1) % len(h.rows)
	}
}

func (h *hunterState) persist(ctx context.Context, path string) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			h.save(path, time.Now())
			return
		case now := <-ticker.C:
			h.save(path, now)
		}
	}
}
