# IronLine agent

The open-source Linux agent and Node.js middleware for [IronLine](https://ironline.omegaconceptsdesign.com), an intelligent Linux server security platform.

- `agent/` is the Go agent (standard library only): nftables enforcement, log and process detection, local WAF, web-root malware scanner, and mail-abuse guard.
- `agent/waf/` has the Nginx, Apache, Caddy, Traefik, HAProxy, and Node.js integrations.
- `npm/ironline-waf/` is the zero-dependency middleware and Threat Intelligence API client.

The hosted control plane is not part of this repository.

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
