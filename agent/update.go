package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const releaseOrigin = "https://ironline.omegaconceptsdesign.com"
const feedOrigin = "https://raw.githubusercontent.com/alexpr07/ironline-agent/"
const installedAgent = "/usr/local/sbin/ironline-agent"
const releaseKey = "/etc/ironline/release.pub"
const binaryLimit = 32 << 20

type updateManifest struct {
	Channel string `json:"channel"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
	Expires int64  `json:"expires"`
}

var releaseVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
var releaseRevision = regexp.MustCompile(`^[a-f0-9]{40}$`)

func newerVersion(candidate, installed string) bool {
	if !releaseVersion.MatchString(candidate) || !releaseVersion.MatchString(installed) {
		return false
	}
	a, b := strings.Split(candidate, "."), strings.Split(installed, ".")
	for i := range a {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return false
}

func verifyManifest(raw, signature []byte, key ed25519.PublicKey, channel, arch, current string, now time.Time) (updateManifest, error) {
	var manifest updateManifest
	sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(signature)))
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, raw, sig) {
		return manifest, errors.New("release signature verification failed")
	}
	if json.Unmarshal(raw, &manifest) != nil || (channel != "beta" && channel != "stable") ||
		(arch != "amd64" && arch != "arm64") || manifest.Channel != channel || manifest.Arch != arch ||
		!releaseVersion.MatchString(manifest.Version) || !fingerprintPattern.MatchString(manifest.SHA256) || manifest.Expires <= now.Unix() {
		return manifest, errors.New("invalid or expired release manifest")
	}
	if !newerVersion(manifest.Version, current) {
		return manifest, errNotNewer
	}
	return manifest, nil
}

var errNotNewer = errors.New("release is not newer")
var errRolledBack = errors.New("updated agent unhealthy; previous binary restored and restarted")
var runUpdate = func(context.Context, config) error { return errors.New("signed updates require Linux") }

type updater struct {
	current, target, arch, binary string
	key                           ed25519.PublicKey
	get                           func(context.Context, string, io.Writer, int64) error
	version                       func(context.Context, string) (string, error)
	restart                       func(context.Context) error
	healthy                       func(context.Context, string, time.Time) error
}

func (u updater) install(ctx context.Context, channel string) error {
	if channel == "" || channel == "manual" {
		return nil
	}
	if (channel != "beta" && channel != "stable") || (u.arch != "amd64" && u.arch != "arm64") {
		return errors.New("unsupported release channel or architecture")
	}
	prefix := "/releases/" + channel + "/" + u.arch + "/"
	var manifest, signature strings.Builder
	if err := u.get(ctx, prefix+"manifest.json", &manifest, 4096); err != nil {
		return err
	}
	if err := u.get(ctx, prefix+"manifest.sig", &signature, 256); err != nil {
		return err
	}
	verified, err := verifyManifest([]byte(manifest.String()), []byte(signature.String()), u.key, channel, u.arch, u.current, time.Now())
	if (err == nil || errors.Is(err, errNotNewer)) && u.target != "" && u.target != verified.Version {
		return errors.New("signed release does not match the authorized version")
	}
	if errors.Is(err, errNotNewer) {
		return nil
	}
	if err != nil {
		return err
	}
	stage, err := os.CreateTemp(filepath.Dir(u.binary), ".ironline-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(stage.Name())
	defer stage.Close()
	sum := sha256.New()
	if err := u.get(ctx, prefix+"ironline-agent-"+verified.Version, io.MultiWriter(stage, sum), binaryLimit); err != nil {
		return err
	}
	if fmt.Sprintf("%x", sum.Sum(nil)) != verified.SHA256 {
		return errors.New("release binary SHA-256 mismatch")
	}
	if err := stage.Chmod(0755); err != nil {
		return err
	}
	if err := stage.Sync(); err != nil {
		return err
	}
	if err := stage.Close(); err != nil {
		return err
	}
	if reported, err := u.version(ctx, stage.Name()); err != nil || reported != verified.Version {
		return errors.New("release binary reported the wrong version")
	}
	backup := u.binary + ".previous"
	nextBackup := stage.Name() + ".previous"
	defer os.Remove(nextBackup)
	if err := os.Link(u.binary, nextBackup); err != nil {
		return err
	}
	if err := os.Rename(nextBackup, backup); err != nil {
		return err
	}
	if err := os.Rename(stage.Name(), u.binary); err != nil {
		return err
	}
	since := time.Now()
	startup, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	err = u.restart(startup)
	if err == nil {
		err = u.healthy(startup, verified.Version, since)
	}
	if err == nil {
		return nil
	}
	if restore := os.Rename(backup, u.binary); restore != nil {
		return fmt.Errorf("updated agent unhealthy and restore failed: %w", restore)
	}
	rollback, cancelRollback := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelRollback()
	if restore := u.restart(rollback); restore != nil {
		return fmt.Errorf("previous binary restored but restart failed: %w", restore)
	}
	return fmt.Errorf("%w: %v", errRolledBack, err)
}

func fetchRelease(ctx context.Context, revision, path string, destination io.Writer, max int64) error {
	if !releaseRevision.MatchString(revision) {
		return errors.New("invalid pinned release revision")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedOrigin+revision+path, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength > max {
		return fmt.Errorf("release download rejected (HTTP %d)", res.StatusCode)
	}
	n, err := io.Copy(destination, io.LimitReader(res.Body, max+1))
	if err == nil && n > max {
		return errors.New("release download exceeded its limit")
	}
	return err
}

func updaterClient(cfg config) *client {
	return &client{base: cfg.origin.String(), token: cfg.token, host: cfg.host, updater: true,
		http: &http.Client{Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *client) updateOptOut(ctx context.Context) error {
	if c.base != releaseOrigin {
		return errors.New("update opt-out requires the official IronLine origin")
	}
	res, err := c.request(ctx, http.MethodPost, "/api/agent/update-opt-out", nil)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("update opt-out returned HTTP %d", res.StatusCode)
	}
	return nil
}

func (c *client) reportUpdate(ctx context.Context, version, target, status string) {
	data, _ := json.Marshal(struct {
		Version string `json:"version"`
		Target  string `json:"target,omitempty"`
		Status  string `json:"status"`
	}{version, target, status})
	report, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if res, err := c.request(report, http.MethodPost, "/api/agent/update-status", data); err == nil {
		res.Body.Close()
	}
}

func runPinnedUpdate(ctx context.Context, api *client, policy remotePolicy, current string, install func() error) error {
	if policy.UpdateChannel == "" || policy.UpdateChannel == "manual" {
		// An unauthenticated or unentitled response is not proof the updater was disabled.
		if policy.UpdateStatus != "" {
			status := "held"
			if policy.UpdateStatus == "manual" || policy.UpdateStatus == "off" {
				status = "disabled"
			}
			api.reportUpdate(ctx, current, "", status)
		}
		return nil
	}
	target := policy.UpdateVersion
	if (policy.UpdateChannel != "stable" && policy.UpdateChannel != "beta") || !releaseRevision.MatchString(policy.UpdateRevision) ||
		!releaseVersion.MatchString(target) || target != current && !newerVersion(target, current) {
		return errors.New("invalid pinned update policy")
	}
	if target != current {
		api.reportUpdate(ctx, current, target, "checking")
	}
	err := install()
	switch {
	case errors.Is(err, errRolledBack):
		api.reportUpdate(ctx, current, target, "rolled_back")
	case err != nil:
		api.reportUpdate(ctx, current, target, "failed")
	case current == target:
		api.reportUpdate(ctx, current, target, "current")
	default:
		api.reportUpdate(ctx, target, target, "updated")
	}
	return err
}
