# Local WAF integration

### Apache response evidence

Install the updated `apcheck.lua` and add the `CustomLog` line from `apache.conf`
inside each protected virtual host. Keep your normal access logs. On RHEL-family
distributions use `/var/log/httpd/ironline-evidence.log`. The dedicated log records
only an agent-generated event ID and final HTTP status, not visitor headers or
payloads. This links the response even when regular access logs show a Cloudflare
edge address. Include the file in your normal log rotation.

Agent v0.5.8 uses that same status-only log for investigation traffic, including
unusual requests that matched no fixed rule. The Lua hook supplies the trusted
visitor, method, site and request target locally; the dedicated log supplies the
final response. This also works when ordinary access logs still show CDN
addresses. Keep trusted proxy configuration in place.


Start in Local WAF **Monitor** in `/app`. Enable **Enforce** after verifying benign application actions. Global firewall **Off** stops the listener; firewall **Monitor** can enforce HTTP decisions but cannot add kernel drops. `IRONLINE_WAF_LISTEN` defaults to `/run/ironline/waf.sock` (group `www-data`, override with `IRONLINE_WAF_GROUP`). For loopback examples set `IRONLINE_WAF_LISTEN=127.0.0.1:9099` in `/etc/ironline/config` and restart the agent. Never expose either check endpoint or bridge publicly. Treat local processes and the selected socket group as trusted.

| Integration | File / behavior |
|---|---|
| Nginx | `nginx.conf`: `auth_request` over Unix socket. 50 ms connect/read/send timeouts, upstream failures mapped to allow. |
| Apache | `apache.conf` + `apcheck.lua`: `mod_lua` pre-handler with LuaSocket and a 50 ms socket timeout. Supports Browser Challenge on HTTPS with the supplied proxy route. |
| Caddy | `caddy.conf`, plus `node node.mjs` as a local bridge. Its agent check fails open at 50 ms. |
| Traefik | `traefik.yml`, plus `node node.mjs` as a local bridge in the same network namespace. Its agent check fails open at 50 ms. |
| HAProxy | `haproxy.cfg` + `hacheck.lua`: HTTP-request Lua hook. Non-403 responses or agent failures allow the request. |
| Node | `node.mjs`: Express `app.use(wafMiddleware)`; for Fastify call `wafDenied(request.raw)` in `onRequest` and stop with `reply.code(403).send()` only if denied. In raw `http` call `wafDenied(req)` before dispatch. You can supply an already-buffered `rawBody` in Express or a bounded `Buffer` to `wafDenied`. |

On Apache, install the script outside the root-only `/etc/ironline` directory:

```sh
sudo install -d -o root -g root -m 0755 /usr/local/share/ironline
sudo install -o root -g root -m 0644 apcheck.lua /usr/local/share/ironline/apcheck.lua
```

The hook skips plain, query-free GET/HEAD requests with common static asset extensions. Do not serve dynamic or untrusted uploads under those extensions. Configure `mod_remoteip` with the CDN’s current trusted ranges so both the check and challenge proxy see the same client IP. Without `mod_remoteip`, the Lua hook uses `CF-Connecting-IP` only when the connecting peer is inside Cloudflare’s published IPv4 and IPv6 ranges; other senders cannot set their own address. Use `mod_remoteip` for Challenge so IP forwarding stays consistent across both routes.

**Browser Challenge (agent v0.5.1):** Use the Apache HTTPS example with `mod_proxy`, `mod_proxy_http`, and `mod_headers`. The hook turns a flagged local 429 into a same-origin 303 for a GET, then proxies the challenge page and verification under `/_ironline/challenge`. Do not cache challenge responses. The page runs a small WebCrypto proof of work and sets an IP- and host-bound, Secure, HttpOnly, one-hour pass; completion time varies by device. Suspicious non-GET requests receive 429 without replay. The pass works only in Challenge mode and does not override Enforce. This adds friction but is not bot authentication or a substitute for WAF Enforce; programmable clients can implement the protocol. Other bundled proxy snippets and the npm package do not present the challenge; use Monitor or Enforce with them.

Caddy/Traefik native forward authentication can block if the **bridge itself** is down. The standard Nginx `auth_request` and Apache Lua pre-handler examples inspect URI and selected headers only; consuming the request stream there can break the application. For a **reverse-proxy** deployment, optionally run `node body-proxy.mjs` locally and use `nginx-body.conf` or `apache-body.conf` instead. The proxy defaults to loopback port 9101, the application to loopback port 3000, and the agent to loopback port 9099; override with `IRONLINE_BODY_PROXY_PORT`, `IRONLINE_APP_PORT`, or `IRONLINE_WAF_PORT`. Use trusted client IP handling at the front proxy and overwrite `X-IronLine-Client-IP` there. Do not expose any of these loopback ports publicly.

The optional body proxy inspects uncompressed form, JSON, and text bodies with a known length up to 16 KiB, then forwards the exact bytes if permitted. Larger, compressed, multipart, or unknown-length uploads are inspected by metadata only. This example supports Monitor/Enforce, not Browser Challenge, WebSocket upgrades, or applications served directly by Apache. The WAF check fails open on an agent error/timeout; if the body proxy itself stops, the application route is unavailable unless the operator configures a fallback. Validate the configuration with your application's uploads before enabling Enforce. Full bodies stay local; detected matches can send a field name and short signature excerpt to the account's console.

Always overwrite client IP and original request headers from trusted proxy metadata. Configure trusted-proxy handling first when behind a CDN; never trust arbitrary user-supplied forwarding headers. Verify that the proxy host is not listening on publicly reachable ports 9099 or 9100. If a TCP firewall is in front of a CDN, a local nftables entry for the observed client IP won't block the CDN's network packets; the HTTP decision still applies.
