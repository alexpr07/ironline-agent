# IronLine agent

The open-source Linux agent and Node.js middleware for [IronLine](https://ironline.omegaconceptsdesign.com), an intelligent Linux server security platform.

- `agent/` is the Go agent (standard library only): nftables enforcement, log and process detection, local WAF, web-root malware scanner, and mail-abuse guard.
- `agent/waf/` has the Nginx, Apache, Caddy, Traefik, HAProxy, and Node.js integrations.
- `npm/ironline-waf/` is the zero-dependency middleware and Threat Intelligence API client.

The hosted control plane is not part of this repository.

### Optional configuration-file checks and critical directories (0.6.2)

Set `IRONLINE_SITE_ROOTS=www.example.com=/var/www/example,shop.example.com=/srv/www/shop` in `/etc/ironline/config` for up to 64 exact hostnames and dedicated, non-symlink document roots. Broad scan roots, wildcards and IPs are not mappings. Supported exact GET/HEAD configuration-file requests can report a metadata-only present/absent/unknown result and timestamp; root paths and file contents stay on the host. Presence does not establish public access.

The root-run Linux agent watches `/etc`, `/usr`, `/var`, `/home`, `/boot`, `/opt`, and `/srv` by default when protection is active. It sees only the service sandbox's directory view; that view can mask host paths such as `/home`. Set `IRONLINE_CRITICAL_WATCH=off` to opt out. Fleet can show missing, deleted, moved, replaced, restored, or watch-lost reports. The original directory identity is retained across restarts; a replacement does not count as recovery. The watcher does not identify an actor or destination, move files, or change firewall settings.

If `/var` moves and the state directory becomes unavailable, the running agent can still report from memory and retry saving state. A restart before storage returns can lose changes not yet saved.

**0.6.3 Beta:** `IRONLINE_SYSTEM_WATCH=on` opts into a separate local integrity baseline for `/etc/passwd`, `/etc/group`, `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d`, `/etc/crontab`, `/etc/cron.d`, and `/etc/systemd/system`. The agent scans regular files while active and skips symlinks, including systemd links. It does not watch home directories or SSH key files as part of this baseline. Telemetry sends fixed categories such as `system-config/sshd-dropins` and a change type, not file names, contents, or hashes. These reports identify changes, not actors.

**0.6.3 Beta:** `IRONLINE_LOCAL_MOVE_DESTINATION=on` allows the Linux agent to log where an original critical directory is now visible if it can verify the same filesystem identity. The path stays in local agent logs, is not sent to Fleet or webhooks, and may be unavailable. It does not identify who moved the directory.

**Unreleased 0.6.8:** Listening-port reporting now requires a socket to persist across two consecutive snapshots before it counts as a listener, and the same confirmation gates new-listener AI items. Transient unconnected UDP client sockets (DNS resolution and similar) no longer surface as unexpected listeners or feed investigations. The console separates currently open unapproved ports from ones that already closed.

**Beta 0.6.7:** Optional boot safety hatch: with IRONLINE_BOOT_MODE=monitor in /etc/ironline/config, enforcement never engages straight out of a system boot â the agent runs in Monitor until the service is restarted on a running system (uptime over ten minutes). Self-update restarts are unaffected. This makes a server reboot a reliable escape hatch if enforcement ever goes wrong, at the cost of enforcement staying off after unattended reboots until manually re-engaged.

**Beta 0.6.6:** The agent reports its configured local enforcement allowlist to the control plane (one-way, display-only) so the console can show each server's break-glass entries. Custom firewall rules can now be scoped per server or fleet-wide from the console.

**Beta 0.6.5:** Verified Cloudflare edge ranges (IPv4 and IPv6) can never become network-enforcement targets: incident indicators, shared subnets, learned blocks and local fast escalation all skip them, since blocking an edge peer would cut legitimate CDN visitors without reaching the attacker behind the proxy. The Apache Lua hook now verifies IPv6 edge ranges too, and the nginx snippet documents optional real-ip recovery for CDN-proxied origins.

**Beta 0.6.4:** Compatible learned WAF rules can require the original request method and, for an account-local user-agent rule, an exact parameter name. The successful-traffic baseline still vetoes a match. Three eligible learned denials spanning two distinct signatures within one minute can deny further WAF requests from the same public visitor for up to 15 minutes. This is in-memory and WAF-only, requires both Enforce modes and fresh unchanged policy, and honors learning, refusals, exclusions, and allowlists. It does not add machine firewall or SSH blocks. During learning, AI-only IP decisions are suppressed whether account-local or shared; independently corroborated non-AI rules remain active. The control plane can set the policy poll cadence per plan (10-120 seconds); the enforcement lease scales with it so fail-safe behavior is unchanged.

For SFTP, use a dedicated non-root account with site-only writes under a root-owned chroot parent. If a move happens, stop transfers and preserve logs and snapshots. Use provider rescue access to verify mounts, paths and ownership against a known backup before restoring; do not automatically move directories back based on an alert.

Optional OpenSSH policy to review on a disposable host before adapting it:

```sshconfig
Match Group ironline-sftp
    ChrootDirectory /srv/sftp/%u
    ForceCommand internal-sftp -d /site
    DisableForwarding yes
    PermitTTY no
    PermitUserRC no
```

Reserve `ironline-sftp` for dedicated non-root transfer accounts, not administrators. Make `/srv/sftp/<user>` and all its parents root-owned and not writable by other users or groups. Grant the transfer user write access only to `/site` within its chroot. Confirm SFTP uploads work, shell and forwarding are denied, and system paths and sibling sites are unreachable in the isolated rehearsal. This is a configuration example, not a live change or protection against moves inside `/site`.

## Install

Create an account in the [IronLine console](https://ironline.omegaconceptsdesign.com/app) and enroll a server to get its token.

**Prebuilt agent (recommended).** Replace `YOUR_IP` with your own IP or CIDR:

```bash
curl -fsSL https://ironline.omegaconceptsdesign.com/install.sh | sudo bash -s -- --allow 'YOUR_IP'
```

**From source.** Go 1.24 is the module minimum; release builds use Go 1.27.5. Linux needs nftables and systemd:

```bash
git clone https://github.com/alexpr07/ironline-agent.git
cd ironline-agent/agent
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o ironline-agent .
sudo bash install.sh ./ironline-agent
```

A source install starts with an empty allowlist, and Enforce stays in Monitor until you set one. Add a trusted address to `IRONLINE_ALLOW` in `/etc/ironline/config`, then run `sudo systemctl restart ironline`.

**Node.js middleware.** This connects your app to the local WAF. It does not install the agent:

```bash
npm install ironline-waf
```

## See exactly what the agent sends

    ironline-agent --print-sample

This prints a synthetic telemetry payload without contacting the service, reading credentials, or changing firewall rules.

## Build it yourself

With Go 1.27.5, from `agent/`:

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o ironline-agent-linux-amd64 .
    sha256sum ironline-agent-linux-amd64

Compare the result with the published [SHA256SUMS](https://ironline.omegaconceptsdesign.com/downloads/SHA256SUMS).

## Optional signed channels (0.6.0+)

0.6.0 is the stable agent; 0.6.1 is pending Stable approval and 0.5.10 is a previous release. The official installer uses the latest approved Stable build after the Worker verifies both architectures. Fresh official installs set up the Stable public key and hourly checks with up to 20 minutes of jitter. Reinstalls preserve settings. Choose Manual with `curl -fsSL https://ironline.omegaconceptsdesign.com/install.sh | sudo bash -s -- --no-auto-update`.

The Worker expands automatic Stable upgrades in 5%, 25%, then 100% waves (rounded up), with at least 24 hours between occupied waves and fresh health evidence. A reported rollback during staging pauses automatic upgrades. Agent 0.6.0 cannot report check results; manually install a newer verified build if it missed its automatic transition to 0.6.1.

First install a trusted 0.6.0+ binary manually on a disposable Linux host. Use Stable unless you intend to test prereleases. Save the [Stable public key](https://ironline.omegaconceptsdesign.com/downloads/stable.pub) as `stable.pub`, or the [Beta public key](https://ironline.omegaconceptsdesign.com/downloads/beta.pub) as `beta.pub`. Run `base64 -d stable.pub | sha256sum` (or substitute `beta.pub`) to hash the raw 32-byte Ed25519 key. Compare with the fingerprint in an independently reviewed checkout of this repository; you can run the same command there on [`keys/stable.pub`](keys/stable.pub) or [`keys/beta.pub`](keys/beta.pub).

| Channel | SHA-256 of decoded public key |
| --- | --- |
| Stable | `7a07324792e489d0fadfb9e88413e6d7c4b8f0fc72f1b9c9c4d1bb494118ea43` |
| Beta | `cc627cda6149b6712ebdaba5d443d832514dbf9755fedc243ec0ebaecc7e1fc7` |

Only after they match, pin the verified **public base64 file** as root with `sudo install -o root -g root -m 0644 stable.pub /etc/ironline/release.pub` (or `sudo install -o root -g root -m 0644 beta.pub /etc/ironline/release-beta.pub` for Beta). Never install a private key on an agent. Pin only channels you intend to trust; one channel’s key never substitutes for the other.

Run `sudo bash tools/enable-updates.sh` from a reviewed checkout. This opts in to a separate randomized hourly systemd timer but does not replace the installed agent. Select Beta or Stable for that host in Fleet. The agent sends enrollment credentials only to the official IronLine policy endpoint. It downloads signed files separately from `https://raw.githubusercontent.com/alexpr07/ironline-agent/release-feed/releases/{channel}/{arch}/` without credentials or redirects. It rejects a version that is not newer. A successful replacement requires an active agent and a fresh successful policy proof from its current PID; otherwise the previous binary is restored and restarted.

If you already enabled the timer, rerun the reviewed bootstrap to install `/usr/local/sbin/ironline-update-check` without replacing your binary. The helper retries only the exact transient control-plane error, after 5 and 15 seconds; signature and rollback failures are not retried. To uninstall the updater, select Manual, disable and stop the timer and service, remove both update units and the helper, then reload systemd.

Smoke-test both architectures with recovery-console access before widening a rollout: check `ironline-agent --version`, `systemctl list-timers ironline-update.timer`, `systemctl status ironline.service`, and `journalctl -u ironline-update.service -u ironline.service -n 50`. Only on an enrolled disposable host with an approved feed, optionally run `sudo systemctl start ironline-update.service` to test without waiting for the timer. Verify a fresh policy sync and normal traffic in Monitor before any enforcement trial. To stop updates, select Manual and run `sudo systemctl disable --now ironline-update.timer`; stop `ironline-update.service` too if active. To recover manually, with the agent stopped restore `/usr/local/sbin/ironline-agent.previous` after verifying its version, then start the agent. Do not remove quarantine while uninstalling. The publisher CI runs a separate throwaway systemd service using fixture bytes and keys, never the installed agent.

### Maintainer setup

1. Create `beta` from the intended release source and protect `beta` and `main` with required checks, reviewed changes, and no force pushes. Restrict `release-feed` to the repository publisher with no force pushes or deletions; keep it data-only. The first publish creates an unborn `release-feed` branch if needed. Allow this repository’s `GITHUB_TOKEN` to write contents for the publisher only. The existing tag build and the hosted fresh installer are unchanged.
2. Configure `beta` and `stable` before running Actions. With a recent authenticated GitHub CLI on `PATH`, run `node tools/configure-channels.mjs --check` from the official checkout. It checks for pre-existing release configuration without changing it. For a new setup on native Windows, specify a **nonexistent** folder named `ironline-keys-NAME` directly under your home directory on local NTFS. Do not create it yourself: the script creates it and verifies that the Windows ACL grants access only to your user before writing keys. A redirected or junction home, non-NTFS drive, or unverifiable ACL is rejected.

   PowerShell:

   ```powershell
   node tools/configure-channels.mjs --apply REVIEWER_LOGIN "$HOME\ironline-keys-release"
   ```

   Git Bash using native Windows Node:

   ```sh
   node tools/configure-channels.mjs --apply REVIEWER_LOGIN "$(cygpath -aw "$HOME/ironline-keys-release")"
   ```

   On Linux, macOS, or WSL, create a private mode-0700 directory on the native POSIX filesystem outside all repos (`install -d -m 0700 /absolute/private/ironline-keys`), then run:

   ```sh
   node tools/configure-channels.mjs --apply REVIEWER_LOGIN /absolute/private/ironline-keys
   ```

   Apply creates two distinct key pairs, prints only public fingerprints, and won’t overwrite existing environments or key files. Keep the private directory offline after provisioning. Set Stable’s required reviewer to someone other than the person initiating the workflow when self-review is disabled. A sole maintainer authenticated as `alexpr07` can explicitly use `--allow-self-review` with `REVIEWER_LOGIN=alexpr07`; that still requires manually approving the protected deployment. Administrator bypass stays disabled in either case.

3. For manual provisioning, pre-create environments `beta` and `stable` using **Selected branches and tags** with one branch rule each (`beta` and `main` respectively), no tag rules. Add the required Stable reviewer and disable administrator bypass. Generate two independent Ed25519 key pairs offline, for example with `name=beta` or `name=stable`:

   ```sh
   umask 077
   openssl genpkey -algorithm ED25519 -out "$name.pem"
   openssl pkcs8 -topk8 -nocrypt -in "$name.pem" -outform DER |
     openssl base64 -A > "$name.private.b64"
   openssl pkey -in "$name.pem" -pubout -outform DER |
     tail -c 32 | openssl base64 -A > "$name.pub"
   openssl base64 -d -A -in "$name.pub" | openssl dgst -sha256
   ```

   In each environment, set `RELEASE_SIGNING_KEY` to its base64 PKCS#8 DER private key and `RELEASE_PUBLIC_KEY` to its raw base64 public key. Set repository variables `BETA_PUBLIC_KEY` and `STABLE_PUBLIC_KEY` to the matching raw public keys. Set `STABLE_POLICY_REVIEWED=true` **only after** confirming administrator bypass is disabled in GitHub settings and provisioning succeeded. Both Stable gates verify required reviewers and custom branch protections via GitHub REST. An explicit administrator-bypass setting of `true` blocks publishing; the attestation is used only when REST omits the field. Remove the attestation if you change the policy, then verify it again before re-enabling publication. Distribute only public keys, using independently verified fingerprints. Keys never go in Git, build jobs, or onto agents.
4. Bump the numeric `agentVersion` and land the agent tree on `beta`. Beta pushes run the pinned builds and the disposable systemd smoke, then sign and publish both architectures. Check both builds on disposable hosts before merging the exact `agent/` tree to `main`. Stable requires approval and validates both unexpired Beta signatures, hashes, version, and signed `sourceTree == git rev-parse HEAD:agent`. It copies those bytes without building again. If the agent tree changed, publish and test a new Beta version first. The publisher rejects downgrades or any changed byte/tree for an existing version.
5. Manifests expire after seven days. Refresh either channel independently by running **Publish signed agent channels** manually on its branch, with Stable approval on `main`. Select the same previously published version and `agent/` tree. Refresh verifies only that channel’s existing signed manifests and binaries: no build, artifact download, or dependency on the other channel. It can renew an expired release. A push rerun for identical bytes does not extend expiry. Feed updates are serialized and never force-pushed. Never rewind the branch to roll back: use Manual and the local backup, then publish a higher fixed version.

   **Request agent signature renewal** checks the existing feed daily at 05:23 UTC and requests a refresh for a channel with 72 hours or less remaining. It skips channels with a queued, running, or approval-pending channel workflow. Stable still requires approval. GitHub schedules can be delayed or disabled; monitor Actions and manifest expiry and dispatch a refresh manually if needed. Renewal never creates a release, promotes Beta, or changes fresh installer downloads.

**Recovering partial setup:** Provisioning is not transactional. If a step fails, keep the generated `.pkcs8.der` and `.pub` files secure. Do not rerun `--apply` against partially configured environments or regenerate keys. Inspect environments, branch/reviewer rules, secrets and pins, and complete only missing steps using the same keys. When supplying an existing DER key to `gh secret set`, base64-encode it to stdin for that environment; never pass the contents as an argument. Leave `STABLE_POLICY_REVIEWED` unset until both channels and Stable protections have been checked. If no release was published and you intend to start over, explicitly remove only the partial configuration you own after review. For any published channel, retain pins and plan rotation before changing keys.

## License

MIT
