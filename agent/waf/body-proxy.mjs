import { createServer, request } from 'node:http';
import { isIP } from 'node:net';
import { pathToFileURL } from 'node:url';

const maxBody = 16 * 1024;
const bodyType = /^(?:application\/(?:x-www-form-urlencoded|(?:[a-z0-9.+-]+\+)?json)|text\/plain)(?:\s*;|$)/i;
const metadata = (value) => typeof value === 'string' && value.length <= 8192 ? value : '';

function proxyHeaders(raw) {
  const headers = { ...raw };
  for (const name of ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'te', 'trailer', 'transfer-encoding', 'upgrade', 'expect', ...String(headers.connection || '').toLowerCase().split(/,\s*/)]) {
    delete headers[name.trim()];
  }
  delete headers['x-ironline-client-ip'];
  return headers;
}

function check(agentPort, req, peer, body) {
  return new Promise((resolve) => {
    const probe = request({
      hostname: '127.0.0.1', port: agentPort, path: '/check', method: body ? 'POST' : 'GET', agent: false,
      signal: AbortSignal.timeout(50),
      headers: {
        'X-Real-IP': peer, 'X-Original-URI': req.url, 'X-Original-Method': req.method,
        'X-Original-Host': metadata(req.headers.host), 'User-Agent': metadata(req.headers['user-agent']),
        ...(body && { 'Content-Length': body.length, 'Content-Type': metadata(req.headers['content-type']) })
      }
    }, (reply) => {
      resolve(reply.statusCode === 403);
      reply.destroy();
    });
    probe.on('error', () => resolve(false));
    probe.end(body);
  }).catch(() => false);
}

export function bodyProxy({ appPort = 3000, agentPort = 9099 } = {}) {
  return createServer({ maxHeaderSize: 16384, requestTimeout: 15000, headersTimeout: 5000 }, async (req, res) => {
    try {
      if (!req.url.startsWith('/') || req.url.startsWith('//') || req.url.length > 8192) {
        res.writeHead(400).end();
        return;
      }
      const forwarded = req.headers['x-ironline-client-ip'];
      const peer = typeof forwarded === 'string' && isIP(forwarded) ? forwarded : '';
      const length = Number(req.headers['content-length']);
      let body;
      if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && Number.isSafeInteger(length) && length > 0 &&
          length <= maxBody && bodyType.test(req.headers['content-type'] || '') &&
          (!req.headers['content-encoding'] || req.headers['content-encoding'] === 'identity')) {
        const chunks = [];
        let total = 0;
        const timeout = setTimeout(() => req.destroy(), 10000);
        try {
          for await (const chunk of req) {
            total += chunk.length;
            if (total > length) { req.destroy(); return; }
            chunks.push(chunk);
          }
        } finally { clearTimeout(timeout); }
        if (total !== length) { res.writeHead(400).end(); return; }
        body = Buffer.concat(chunks, total);
      }
      if (await check(agentPort, req, peer, body)) {
        res.writeHead(403, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' }).end('Forbidden');
        req.resume();
        return;
      }
      const headers = proxyHeaders(req.headers);
      const upstream = request({ hostname: '127.0.0.1', port: appPort, path: req.url, method: req.method, headers }, (reply) => {
        res.writeHead(reply.statusCode, proxyHeaders(reply.headers));
        reply.on('error', () => res.destroy());
        reply.pipe(res);
      });
      upstream.on('error', () => {
        if (!res.headersSent) res.writeHead(502).end('Application unavailable');
        else res.destroy();
      });
      req.once('aborted', () => upstream.destroy());
      res.once('close', () => { if (!res.writableFinished) upstream.destroy(); });
      if (body) upstream.end(body);
      else req.pipe(upstream);
    } catch {
      if (!res.headersSent && !res.destroyed) res.writeHead(400).end();
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.IRONLINE_BODY_PROXY_PORT || '9101');
  const appPort = Number(process.env.IRONLINE_APP_PORT || '3000');
  const agentPort = Number(process.env.IRONLINE_WAF_PORT || '9099');
  if (![port, appPort, agentPort].every((n) => Number.isInteger(n) && n >= 1024 && n <= 65535) ||
      new Set([port, appPort, agentPort]).size !== 3) throw new Error('Use distinct loopback TCP ports between 1024 and 65535');
  bodyProxy({ appPort, agentPort }).listen(port, '127.0.0.1');
}
