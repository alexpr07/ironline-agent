package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func fakeReleaseKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	return private.Public().(ed25519.PublicKey), private
}

func fakeReleaseManifest(t *testing.T, key ed25519.PrivateKey, manifest updateManifest) ([]byte, []byte) {
	t.Helper()
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return raw, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)))
}

func TestVerifyUpdateManifest(t *testing.T) {
	public, private := fakeReleaseKey()
	now := time.Unix(1_800_000_000, 0)
	valid := updateManifest{"beta", "0.10.0", "amd64", strings.Repeat("a", 64), now.Unix() + 60}
	for _, tc := range []struct {
		name   string
		change func(*updateManifest)
		tamper bool
		want   string
	}{
		{name: "valid numeric comparison"},
		{name: "tampered bytes", tamper: true, want: "signature"},
		{name: "wrong channel", change: func(m *updateManifest) { m.Channel = "stable" }, want: "invalid"},
		{name: "wrong architecture", change: func(m *updateManifest) { m.Arch = "arm64" }, want: "invalid"},
		{name: "older", change: func(m *updateManifest) { m.Version = "0.5.99" }, want: "not newer"},
		{name: "equal", change: func(m *updateManifest) { m.Version = "0.6.0" }, want: "not newer"},
		{name: "invalid semver", change: func(m *updateManifest) { m.Version = "0.06.1" }, want: "invalid"},
		{name: "expired", change: func(m *updateManifest) { m.Expires = now.Unix() }, want: "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifest := valid
			if tc.change != nil {
				tc.change(&manifest)
			}
			raw, sig := fakeReleaseManifest(t, private, manifest)
			if tc.tamper {
				raw = append(raw, ' ')
			}
			_, err := verifyManifest(raw, sig, public, "beta", "amd64", "0.6.0", now)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("verify: %v, want %q", err, tc.want)
			}
		})
	}
}

func TestSignedUpdateInstallAndRollback(t *testing.T) {
	for _, scenario := range []string{"manual", "wrong signed target", "hash mismatch", "wrong executable version", "restart fails", "policy sync fails", "success"} {
		t.Run(scenario, func(t *testing.T) {
			original, release := []byte("current executable"), []byte("candidate executable")
			binary := filepath.Join(t.TempDir(), "ironline-agent")
			if err := os.WriteFile(binary, original, 0755); err != nil {
				t.Fatal(err)
			}
			// os.Rename cannot replace a running executable on Windows; the mock never executes the staged file.
			public, private := fakeReleaseKey()
			manifest := updateManifest{"stable", "0.6.1", "arm64", fmt.Sprintf("%x", sha256.Sum256(release)), time.Now().Add(time.Hour).Unix()}
			raw, sig := fakeReleaseManifest(t, private, manifest)
			if scenario == "hash mismatch" {
				release = []byte("tampered executable")
			}
			const prefix = "/releases/stable/arm64/"
			payloads := map[string][]byte{prefix + "manifest.json": raw, prefix + "manifest.sig": sig, prefix + "ironline-agent-0.6.1": release}
			var calls []string
			restarter := 0
			up := updater{current: "0.6.0", arch: "arm64", binary: binary, key: public,
				get: func(_ context.Context, path string, dest io.Writer, limit int64) error {
					body, ok := payloads[path]
					if !ok || int64(len(body)) > limit {
						t.Fatalf("unexpected download: %s (%d)", path, limit)
					}
					calls = append(calls, filepath.Base(path))
					_, err := dest.Write(body)
					return err
				},
				version: func(_ context.Context, path string) (string, error) {
					calls = append(calls, "version")
					if filepath.Dir(path) != filepath.Dir(binary) {
						t.Fatal("staging must be on target filesystem")
					}
					if scenario == "wrong executable version" {
						return "0.6.2", nil
					}
					return manifest.Version, nil
				},
				restart: func(context.Context) error {
					calls = append(calls, "restart")
					restarter++
					actual, _ := os.ReadFile(binary)
					if restarter == 1 && !bytes.Equal(actual, release) || restarter > 1 && !bytes.Equal(actual, original) {
						t.Fatalf("restart %d saw %q", restarter, actual)
					}
					if scenario == "restart fails" && restarter == 1 {
						return errors.New("mock restart failure")
					}
					return nil
				},
				healthy: func(_ context.Context, version string, since time.Time) error {
					calls = append(calls, "health")
					if version != manifest.Version || since.IsZero() {
						t.Fatal("health doesn't require the new version")
					}
					if scenario == "policy sync fails" {
						return errors.New("no policy confirmation")
					}
					return nil
				},
			}
			up.target = manifest.Version
			if scenario == "wrong signed target" {
				up.target = "0.6.2"
			}
			channel := "stable"
			if scenario == "manual" {
				channel = "manual"
			}
			err := up.install(context.Background(), channel)
			actual, _ := os.ReadFile(binary)
			downloads := []string{"manifest.json", "manifest.sig", "ironline-agent-0.6.1"}
			want := map[string][]string{
				"manual": nil, "wrong signed target": downloads[:2], "hash mismatch": downloads, "wrong executable version": append(append([]string{}, downloads...), "version"),
				"restart fails":     append(append([]string{}, downloads...), "version", "restart", "restart"),
				"policy sync fails": append(append([]string{}, downloads...), "version", "restart", "health", "restart"),
				"success":           append(append([]string{}, downloads...), "version", "restart", "health"),
			}[scenario]
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("calls %v, want %v; error %v", calls, want, err)
			}
			if scenario == "wrong signed target" && (err == nil || !strings.Contains(err.Error(), "authorized version")) {
				t.Fatalf("expected target rejection before any binary download or staging: %v", err)
			}
			if scenario == "success" {
				backup, backupErr := os.ReadFile(binary + ".previous")
				if err != nil || backupErr != nil || !bytes.Equal(actual, release) || !bytes.Equal(backup, original) {
					t.Fatalf("successful install/backup: %v %v %q %q", err, backupErr, actual, backup)
				}
			} else if !bytes.Equal(actual, original) || (scenario == "manual") != (err == nil) {
				t.Fatalf("unexpected install for %s: %v, %q", scenario, err, actual)
			}
		})
	}
}

func TestPinnedUpdatePolicyAndReports(t *testing.T) {
	type status struct {
		Version string `json:"version"`
		Target  string `json:"target"`
		Status  string `json:"status"`
	}
	const current, target = "0.6.1", "0.6.2"
	for _, tc := range []struct {
		name, channel, version, revision, held string
		installErr                             error
		reports                                []status
		ran, fails                             bool
	}{
		{"updated", "stable", target, strings.Repeat("a", 40), "", nil,
			[]status{{current, target, "checking"}, {target, target, "updated"}}, true, false},
		{"current", "stable", current, strings.Repeat("a", 40), "", nil,
			[]status{{current, current, "current"}}, true, false},
		{"rollback", "beta", target, strings.Repeat("a", 40), "", errRolledBack,
			[]status{{current, target, "checking"}, {current, target, "rolled_back"}}, true, true},
		{"signature failure", "stable", target, strings.Repeat("a", 40), "", errors.New("signature verification failed"),
			[]status{{current, target, "checking"}, {current, target, "failed"}}, true, true},
		{"held", "manual", "", "", "staged", nil, []status{{current, "", "held"}}, false, false},
		{"disabled", "manual", "", "", "off", nil, []status{{current, "", "disabled"}}, false, false},
		{"mutable ref", "stable", target, "release-feed", "", nil, nil, false, true},
		{"missing target", "stable", "", strings.Repeat("a", 40), "", nil, nil, false, true},
		{"downgrade", "stable", "0.6.0", strings.Repeat("a", 40), "", nil, nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorded := make(chan status, 4)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/agent/policy" {
					if r.Header.Get("X-IronLine-Updater") != "1" || r.Header.Get("X-IronLine-Version") != agentVersion {
						t.Error("updater policy request must identify its capability and version")
					}
					json.NewEncoder(w).Encode(map[string]any{
						"entitled": true, "desired_mode": "monitor", "indicators": []indicator{},
						"update_channel": tc.channel, "update_version": tc.version, "update_revision": tc.revision, "update_status": tc.held,
					})
					return
				}
				if r.URL.Path != "/api/agent/update-status" || r.Method != http.MethodPost || r.Header.Get("X-IronLine-Updater") != "" {
					t.Error("unexpected update status request")
				}
				var data status
				if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
					t.Error(err)
				}
				recorded <- data
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			api := &client{base: srv.URL, http: srv.Client(), updater: true}
			ctx := context.Background()
			p, err := api.policy(ctx)
			if err != nil {
				t.Fatal(err)
			}
			ran := false
			err = runPinnedUpdate(ctx, api, p, current, func() error { ran = true; return tc.installErr })
			if ran != tc.ran || (err != nil) != tc.fails {
				t.Fatalf("unexpected update: ran=%v err=%v", ran, err)
			}
			var got []status
			for len(recorded) > 0 {
				got = append(got, <-recorded)
			}
			if !reflect.DeepEqual(got, tc.reports) {
				t.Fatalf("reports %v want %v", got, tc.reports)
			}
		})
	}
}
