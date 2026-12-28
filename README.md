# IronLine agent

The open-source Linux agent and Node.js middleware for [IronLine](https://ironline.omegaconceptsdesign.com), an intelligent Linux server security platform.

- `agent/` is the Go agent (standard library only): nftables enforcement, log and process detection, local WAF, web-root malware scanner, and mail-abuse guard.
- `agent/waf/` has the Nginx, Apache, Caddy, Traefik, HAProxy, and Node.js integrations.
- `npm/ironline-waf/` is the zero-dependency middleware and Threat Intelligence API client.

The hosted control plane is not part of this repository.

## Install

Create an account in the [IronLine console](https://ironline.omegaconceptsdesign.com/app) and enroll a server to get its token.

**Prebuilt agent (recommended).** Replace `YOUR_IP` with your own IP or CIDR:

```bash
curl -fsSL https://ironline.omegaconceptsdesign.com/install.sh | sudo bash -s -- --allow 'YOUR_IP'
```

**From source.** Needs Go 1.27.5 or newer, nftables, and systemd:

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

## License

MIT
