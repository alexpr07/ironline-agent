//go:build linux && ironline_update_ci

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSignedUpdateSystemdCI(t *testing.T) {
	if os.Getenv("IRONLINE_TEST_SYSTEMD") != "1" {
		t.Skip("only run in the disposable systemd CI job")
	}
	if os.Geteuid() != 0 {
		t.Fatal("systemd fixture requires root on its disposable runner")
	}
	dir, err := os.MkdirTemp("/root", "ironline-update-ci-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	unit := filepath.Base(dir) + ".service"
	unitFile := filepath.Join("/run/systemd/system", unit)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	ctl := func(args ...string) string {
		t.Helper()
		output, err := exec.CommandContext(ctx, "/usr/bin/systemctl", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("systemctl %v: %v\n%s", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	binary := filepath.Join(dir, "fixture-agent")
	write := func(path, value string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), mode); err != nil {
			t.Fatal(err)
		}
	}
	fixture := func(version, started string) string {
		return fmt.Sprintf(`#!/bin/sh
set -eu
if [ "${1:-}" = --version ]; then echo 'IronLine agent %s'; exit; fi
umask 077
printf '{"version":"%s","started":%%s,"pid":%%s}\n' "%s" "$$" > '%s/new-proof'
mv '%s/new-proof' '%s/policy-proof.json'
exec /usr/bin/sleep infinity
`, version, version, started, dir, dir, dir)
	}
	base := fixture("0.6.0", "$(/usr/bin/date +%s%N)")
	candidate := fixture("0.6.1", "$(/usr/bin/date +%s%N)")
	stale := fixture("0.6.2", "1")
	write(binary, base, 0755)
	write(unitFile, fmt.Sprintf(`[Service]
Type=simple
ExecStart=%s
Restart=no
TimeoutStopSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=%s
`, binary, dir), 0644)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if data, err := exec.CommandContext(cleanup, "/usr/bin/systemctl", "stop", unit).CombinedOutput(); err != nil {
			t.Errorf("stop fixture %s: %v: %s", unit, err, data)
		}
		if err := os.Remove(unitFile); err != nil {
			t.Error(err)
		}
		if data, err := exec.CommandContext(cleanup, "/usr/bin/systemctl", "daemon-reload").CombinedOutput(); err != nil {
			t.Errorf("reload after fixture: %v: %s", err, data)
		}
	})
	ctl("daemon-reload")
	before := time.Now()
	ctl("start", unit)
	healthy := updatedAgentHealthy(dir, unit)
	if err := healthy(ctx, "0.6.0", before); err != nil {
		t.Fatal(err)
	}
	oldPID := ctl("show", "-p", "MainPID", "--value", unit)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	run := func(current, next, content string) error {
		payload := []byte(content)
		raw, err := json.Marshal(updateManifest{"beta", next, runtime.GOARCH, fmt.Sprintf("%x", sha256.Sum256(payload)), time.Now().Add(time.Hour).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		prefix := "/releases/beta/" + runtime.GOARCH + "/"
		files := map[string][]byte{
			prefix + "manifest.json": raw, prefix + "manifest.sig": []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))),
			prefix + "ironline-agent-" + next: payload,
		}
		u := updater{current: current, arch: runtime.GOARCH, binary: binary, key: pub,
			get: func(_ context.Context, path string, out io.Writer, limit int64) error {
				body, ok := files[path]
				if !ok || int64(len(body)) > limit {
					return fmt.Errorf("invalid fixture read: %s", path)
				}
				_, err := io.Copy(out, bytes.NewReader(body))
				return err
			},
			version: func(ctx context.Context, path string) (string, error) {
				value, err := exec.CommandContext(ctx, path, "--version").Output()
				return strings.TrimPrefix(strings.TrimSpace(string(value)), "IronLine agent "), err
			},
			restart: restartAgentUnit(unit),
			healthy: func(ctx context.Context, version string, since time.Time) error {
				ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				return healthy(ctx, version, since)
			},
		}
		return u.install(ctx, "beta")
	}
	if err := run("0.6.0", "0.6.1", candidate); err != nil {
		t.Fatal(err)
	}
	if saved, err := os.ReadFile(binary + ".previous"); err != nil || string(saved) != base {
		t.Fatalf("successful install did not keep the previous binary: %v", err)
	}
	pid := ctl("show", "-p", "MainPID", "--value", unit)
	if pid == oldPID || pid == "0" {
		t.Fatalf("service did not restart: %s", pid)
	}
	rollback := time.Now()
	if err := run("0.6.1", "0.6.2", stale); err == nil || !strings.Contains(err.Error(), "previous binary restored and restarted") {
		t.Fatalf("active service with a stale proof should roll back: %v", err)
	}
	if installed, err := os.ReadFile(binary); err != nil || string(installed) != candidate {
		t.Fatalf("rollback did not restore the accepted executable: %v", err)
	}
	if err := healthy(ctx, "0.6.1", rollback); err != nil {
		t.Fatalf("restored service did not produce fresh proof: %v", err)
	}
	if after := ctl("show", "-p", "MainPID", "--value", unit); after == pid || after == "0" {
		t.Fatalf("rollback did not restart the prior service: %s", after)
	}
}
