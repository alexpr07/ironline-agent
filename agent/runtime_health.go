package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

const agentState = "/var/lib/ironline"

type runtimeHealth struct {
	Version  string `json:"version"`
	PolicyAt *int64 `json:"policy_at"`
	ScanAt   *int64 `json:"scan_at"`
	AccessAt *int64 `json:"access_at"`
	Panel    string `json:"panel"`
}

func stamp(value int64) *int64 {
	if value > 0 {
		return &value
	}
	return nil
}

func detectPanel(exists func(string) bool) string {
	for _, panel := range []struct{ name, path string }{
		{"cpanel", "/usr/local/cpanel/cpanel"}, {"plesk", "/usr/local/psa/version"}, {"plesk", "/opt/psa/version"},
		{"directadmin", "/usr/local/directadmin/directadmin"},
	} {
		if exists(panel.path) {
			return panel.name
		}
	}
	return ""
}

func writePrivate(path string, data any) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ironline-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

type healthClock struct {
	policy, scan atomic.Int64
	started      int64
	proven       bool
}

type policyProof struct {
	Version string `json:"version"`
	Started int64  `json:"started"`
	PID     int    `json:"pid"`
}

func (h *healthClock) policySynced(at time.Time) {
	h.policy.Store(at.Unix())
	if !h.proven {
		h.proven = writePrivate(filepath.Join(agentState, "policy-proof.json"), policyProof{agentVersion, h.started, os.Getpid()}) == nil
	}
}
