package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func trustedFile(path string, max int64, modes ...os.FileMode) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > max || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("expected a root-owned, non-writable regular file")
	}
	if len(modes) != 0 {
		var allowed bool
		for _, mode := range modes {
			allowed = allowed || info.Mode() == mode
		}
		if !allowed {
			return nil, errors.New("unexpected permissions on trusted file")
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(data)) > max {
		return nil, errors.New("file exceeds size limit")
	}
	return data, err
}

func trustedDir(path string) bool {
	for {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
		if parent := filepath.Dir(path); parent != path {
			path = parent
		} else {
			return true
		}
	}
}

func init() {
	runUpdate = func(ctx context.Context, cfg config) error {
		if os.Geteuid() != 0 || !trustedDir("/etc/ironline") || !trustedDir(filepath.Dir(installedAgent)) {
			return errors.New("updater requires root and trusted installation directories")
		}
		if executable, err := os.Executable(); err != nil || executable != installedAgent {
			return errors.New("run the installed IronLine executable to update")
		}
		if cfg.origin.String() != releaseOrigin {
			return errors.New("signed updates require the official IronLine origin")
		}
		lock, err := os.OpenFile(filepath.Join(filepath.Dir(installedAgent), ".ironline-update.lock"), os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			return errors.New("another IronLine update is running")
		}
		api := updaterClient(cfg)
		policy, err := api.policy(ctx)
		if err != nil {
			return err
		}
		return runPinnedUpdate(ctx, api, policy, agentVersion, func() error {
			keyPath := releaseKey
			switch policy.UpdateChannel {
			case "beta":
				keyPath = "/etc/ironline/release-beta.pub"
			case "stable":
			default:
				return errors.New("unsupported release channel")
			}
			raw, err := trustedFile(keyPath, 128, 0600, 0644)
			if err != nil {
				return err
			}
			key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(raw)))
			if err != nil || len(key) != ed25519.PublicKeySize {
				return errors.New("invalid Ed25519 release public key")
			}
			u := updater{current: agentVersion, target: policy.UpdateVersion, arch: runtime.GOARCH, binary: installedAgent, key: key,
				get: func(ctx context.Context, path string, dst io.Writer, limit int64) error {
					return fetchRelease(ctx, policy.UpdateRevision, path, dst, limit)
				},
				version: func(ctx context.Context, path string) (string, error) {
					probe, cancel := context.WithTimeout(ctx, 5*time.Second)
					defer cancel()
					value, err := exec.CommandContext(probe, path, "--version").Output()
					return strings.TrimPrefix(strings.TrimSpace(string(value)), "IronLine agent "), err
				},
				restart: restartAgentUnit("ironline.service"),
				healthy: updatedAgentHealthy(agentState, "ironline.service"),
			}
			return u.install(ctx, policy.UpdateChannel)
		})
	}
}

func restartAgentUnit(unit string) func(context.Context) error {
	return func(ctx context.Context) error {
		return exec.CommandContext(ctx, "/usr/bin/systemctl", "restart", unit).Run()
	}
}

func updatedAgentHealthy(state, unit string) func(context.Context, string, time.Time) error {
	return func(ctx context.Context, version string, since time.Time) error {
		if !trustedDir(state) {
			return errors.New("untrusted agent state directory")
		}
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			var proof policyProof
			data, err := trustedFile(filepath.Join(state, "policy-proof.json"), 512)
			if err == nil && json.Unmarshal(data, &proof) == nil && proof.Version == version && proof.Started >= since.UnixNano() && proof.PID > 1 &&
				exec.CommandContext(ctx, "/usr/bin/systemctl", "is-active", "--quiet", unit).Run() == nil {
				raw, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "-p", "MainPID", "--value", unit).Output()
				if err == nil && strings.TrimSpace(string(raw)) == strconv.Itoa(proof.PID) {
					return nil
				}
			}
			select {
			case <-ctx.Done():
				return errors.New("no successful policy sync from the updated service")
			case <-ticker.C:
			}
		}
	}
}
