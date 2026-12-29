#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

[[ "$EUID" == 0 && $# == 0 ]] || { echo 'Run as root: bash tools/enable-updates.sh' >&2; exit 1; }
valid_release_key() {
  local key="$1" owner mode size decoded
  [[ -f "$key" && ! -L "$key" ]] && read -r owner mode size < <(stat -c '%u %a %s' "$key") &&
    [[ "$owner" == 0 && "$mode" =~ ^(644|600)$ && "$size" -le 128 ]] &&
    decoded=$(base64 --decode < "$key" | wc -c) && [[ "$decoded" == 32 ]]
}
valid_release_key /etc/ironline/release.pub || valid_release_key /etc/ironline/release-beta.pub ||
  { echo 'Pin a root-owned Stable (release.pub) or Beta (release-beta.pub) key in /etc/ironline first (mode 0644 or 0600).' >&2; exit 1; }
version=$(/usr/local/sbin/ironline-agent --version)
[[ "$version" =~ ^IronLine\ agent\ (0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] &&
  [[ "${BASH_REMATCH[1]}" != 0 || "${BASH_REMATCH[2]}" -ge 6 ]] ||
  { echo 'Install IronLine agent 0.6.0 or later manually first.' >&2; exit 1; }
systemctl cat ironline.service >/dev/null
for dir in / /usr /usr/local /usr/local/sbin /etc /etc/systemd /etc/systemd/system; do
  [[ -d "$dir" && ! -L "$dir" ]] && read -r owner mode < <(stat -c '%u %a' "$dir") &&
    [[ "$owner" == 0 ]] && (( (8#$mode & 022) == 0 )) ||
    { echo 'Updater installation requires trusted root-owned directories.' >&2; exit 1; }
done
for target in /usr/local/sbin/ironline-update-check /etc/systemd/system/ironline-update.{service,timer}; do
  [[ ! -L "$target" && ( ! -e "$target" || -f "$target" ) ]] ||
    { echo 'Unexpected updater installation target.' >&2; exit 1; }
done
(
  stage=$(mktemp -d /usr/local/sbin/.ironline-update-check.XXXXXXXX)
  trap 'rm -f -- "$stage/source" "$stage/check"; rmdir -- "$stage"' EXIT
  cat > "$stage/source" <<'SHIM'
#!/usr/bin/env bash
set -eu
for pause in 0 5 15; do
  if ((pause)); then sleep "$pause"; fi
  if message=$(/usr/local/sbin/ironline-agent --update 2>&1); then exit 0; else status=$?; fi
  printf '%s\n' "$message" >&2
  [[ $message =~ ^[0-9]{4}/[0-9]{2}/[0-9]{2}\ [0-9]{2}:[0-9]{2}:[0-9]{2}\ could\ not\ reach\ the\ control\ plane$ ]] || exit "$status"
done
exit "$status"
SHIM
  install -o root -g root -m 0755 -- "$stage/source" "$stage/check"
  mv -fT -- "$stage/check" /usr/local/sbin/ironline-update-check
)
cat > /etc/systemd/system/ironline-update.service <<'UNIT'
[Unit]
Description=IronLine signed agent update
Wants=network-online.target
After=network-online.target
ConditionPathExists=|/etc/ironline/release.pub
ConditionPathExists=|/etc/ironline/release-beta.pub

[Service]
Type=oneshot
EnvironmentFile=/etc/ironline/config
LoadCredential=agent-token:/etc/ironline/token
ExecStart=/usr/local/sbin/ironline-update-check
TimeoutStartSec=5min
NoNewPrivileges=true
CapabilityBoundingSet=
ProtectSystem=strict
ReadWritePaths=/usr/local/sbin
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=true
LockPersonality=true
UNIT
cat > /etc/systemd/system/ironline-update.timer <<'UNIT'
[Unit]
Description=Check for signed IronLine updates hourly

[Timer]
OnCalendar=hourly
RandomizedDelaySec=20min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
chmod 0644 /etc/systemd/system/ironline-update.{service,timer}
systemctl daemon-reload
systemctl enable --now ironline-update.timer
echo 'Signed update checks enabled. Set the update channel for this server in Fleet.'
