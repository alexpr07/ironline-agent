# ironline-waf

Node.js middleware for the [IronLine](https://ironline.omegaconceptsdesign.com) Local WAF, plus a Threat Intelligence API client.

```bash
npm install ironline-waf
```

The middleware needs the [IronLine agent](https://github.com/alexpr07/ironline-agent) running on the same server.

For small form, JSON, or plain-text request bodies, put the middleware **after** your
framework's bounded body parser and **before** route handlers. Supply the exact
raw `Buffer` as `req.rawBody` or with `getBody(req)`, such as a buffer captured in
Express's parser `verify` callback. IronLine sends at most 16 KiB to the local
agent. Missing, larger, compressed, and multipart bodies fall back to metadata
inspection. The middleware does not read or drain the request stream.

Zero runtime dependencies. Node.js 20 or newer. The Local WAF and the Threat Intelligence API client are independent.

```js
import { ironlineWaf } from 'ironline-waf';

app.use(ironlineWaf({ timeout: 50, staticPrefixes: ['/assets/'] }));
```

Use `app.use` in Express or Connect; in raw HTTP use `createServer((req, res) => waf(req, res, () => handle(req, res)))`, where `waf = ironlineWaf()`. No request bodies are read or forwarded. The agent must listen on `127.0.0.1:9099` or on a configured Unix socket such as `ironlineWaf({ socketPath: '/run/ironline/waf.sock' })`. Only an explicit `403` denies traffic; timeouts, network failures, and other status codes allow traffic. Static bypass is off by default. Opt in only for dedicated, trusted static directories; bypass accepts simple GET/HEAD paths without query strings. `getPeer` may resolve the peer using your trusted proxy configuration; never accept arbitrary client-supplied `X-Forwarded-For`.

```js
import { createIntelClient } from 'ironline-waf';

const intel = createIntelClient({ apiKey: process.env.IRONLINE_INTEL_KEY });
const result = await intel.checkIP('8.8.8.8');
const feed = await intel.getFeed({ direction: 'in', limit: 500 });
```

Create a key in the IronLine console (Starter or higher). Keep it on the server. Both endpoints share the account’s daily UTC quota. HTTP failures include `error.status`; `429` additionally includes `error.retryAfter` in seconds. The client follows no redirects. Configure `baseUrl` only for an IronLine server you trust. Successful results give advisory signals, not proof of maliciousness; observe `ttl` and expiry before applying rules.
