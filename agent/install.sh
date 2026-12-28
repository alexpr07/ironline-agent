#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ "$EUID" != 0 || $# != 1 ]]; then
  echo 'Usage: sudo bash install.sh ./ironline-agent (native Linux build)' >&2
  exit 1
fi
for cmd in nft journalctl systemctl install; do
  command -v "$cmd" >/dev/null || { echo "Missing $cmd; Ubuntu requires systemd and the nftables package." >&2; exit 1; }
done
[[ -f "$1" ]] || { echo 'Agent binary not found' >&2; exit 1; }
binary=$(readlink -f -- "$1")
"$binary" --version
[[ ! -e /etc/ironline && ! -e /usr/local/sbin/ironline-agent && ! -e /etc/systemd/system/ironline.service ]] ||
  { echo 'Existing IronLine installation. Follow the upgrade or removal instructions.' >&2; exit 1; }
here=$(dirname -- "$(readlink -f -- "$0")")
[[ -f "$here/ironline.service" ]] || { echo 'Keep ironline.service beside the installer.' >&2; exit 1; }

read -r -p 'IronLine HTTPS origin [https://ironline.omegaconceptsdesign.com]: ' origin
origin=${origin:-https://ironline.omegaconceptsdesign.com}
[[ "$origin" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?$ || "$origin" =~ ^http://127\.0\.0\.1:[0-9]{1,5}$ ]] ||
  { echo 'Enter an HTTPS origin without a path, or a loopback test origin.' >&2; exit 1; }
read -rs -p 'Server enrollment token: ' token
printf '\n'
[[ "$token" =~ ^[A-Za-z0-9_-]{43}$ ]] || { echo 'Invalid enrollment token.' >&2; exit 1; }

install -o root -g root -m 0700 -d /etc/ironline
printf '%s\n' "$token" > /etc/ironline/token
unset token
printf 'IRONLINE_URL=%s\nIRONLINE_ALLOW=\n' "$origin" > /etc/ironline/config
install -o root -g root -m 0755 -- "$binary" /usr/local/sbin/ironline-agent
install -o root -g root -m 0644 -- "$here/ironline.service" /etc/systemd/system/ironline.service
systemctl daemon-reload
systemctl enable --now ironline.service
echo 'IronLine started in monitor mode. See: journalctl -u ironline -n 30'
