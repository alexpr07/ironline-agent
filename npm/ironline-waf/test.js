import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createIntelClient, ironlineWaf } from './index.js';

async function listen(t, handler, socketPath) {
  const server = createServer(handler);
  if (socketPath) server.listen(socketPath);
  else server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.closeAllConnections();
    return new Promise((resolve) => server.close(resolve));
  });
  return server;
}

test('WAF forwards trusted metadata, honors only 403, and fails open on timeout', async (t) => {
  const requests = [];
  const waf = await listen(t, (req, res) => {
    requests.push({ url: req.url, method: req.method, headers: req.headers });
    const target = req.headers['x-original-uri'];
    if (target === '/timeout') return;
    res.writeHead(target === '/denied' ? 403 : target === '/error' ? 500 : 200).end();
  });
  const middleware = ironlineWaf({ port: waf.address().port, timeout: 75, staticPrefixes: ['/assets/'] });
  const app = await listen(t, (req, res) => middleware(req, res, () => res.end('application')));
  const url = `http://127.0.0.1:${app.address().port}`;
  const rejected = await fetch(`${url}/denied`, { method: 'POST', headers: { 'X-Forwarded-For': '8.8.8.8' }, body: 'local private payload' });
  assert.equal(rejected.status, 403);
  assert.equal(await rejected.text(), 'Forbidden');
  assert.equal(requests[0].url, '/check');
  assert.equal(requests[0].method, 'GET');
  assert.equal(requests[0].headers['x-real-ip'], '127.0.0.1');
  assert.equal(requests[0].headers['x-original-method'], 'POST');
  assert.equal(requests[0].headers['x-original-uri'], '/denied');
  assert.equal(requests[0].headers['x-original-host'], new URL(url).host);
  assert.equal(requests[0].headers['x-forwarded-for'], undefined);
  for (const path of ['/error', '/timeout', '/assets/logo.svg']) {
    assert.equal(await (await fetch(url + path)).text(), 'application');
  }
  assert.equal(requests.length, 3);
  assert.equal(await (await fetch(`${url}/assets/logo.svg?v=1`)).text(), 'application');
  assert.equal(requests.length, 4, 'query-string requests never bypass the WAF');
  assert.throws(() => ironlineWaf({ staticPrefixes: ['/'] }), /Invalid IronLine WAF options/);
});

test('WAF supports a Unix-domain socket', { skip: process.platform === 'win32' }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'ironline-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const socketPath = join(dir, 'hook.sock');
  await listen(t, (_req, res) => res.writeHead(403).end(), socketPath);
  const middleware = ironlineWaf({ socketPath });
  const app = await listen(t, (req, res) => middleware(req, res, () => res.end('application')));
  assert.equal((await fetch(`http://127.0.0.1:${app.address().port}/`)).status, 403);
});

test('CTI client uses bearer auth, encodes IPv6, parses feed, rejects redirects, and returns quota retry time', async (t) => {
  const key = `il_intel_${'x'.repeat(43)}`;
  const requests = [];
  const subnet = { cidr: '64.6.64.0/24', direction: 'in', reporters: 3, ttl: 1209600, expires: 1901209600 };
  const provider = await listen(t, (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    requests.push({ url, auth: req.headers.authorization });
    if (url.searchParams.get('ip') === '8.8.8.8') {
      res.writeHead(302, { Location: '/never' }).end();
    } else if (url.searchParams.get('limit') === '2') {
      res.writeHead(429, { 'Retry-After': '60' }).end();
    } else if (url.pathname.endsWith('/check')) {
      res.end(JSON.stringify({ ip: url.searchParams.get('ip'), malicious: false, indicators: [], subnets: [] }));
    } else {
      res.end(JSON.stringify({ count: 0, indicators: [], subnets: [subnet] }));
    }
  });
  const client = createIntelClient({ apiKey: key, baseUrl: `http://127.0.0.1:${provider.address().port}` });
  assert.deepEqual(await client.checkIP('2606:4700::1111'), { ip: '2606:4700::1111', malicious: false, indicators: [], subnets: [] });
  assert.equal(requests[0].url.pathname, '/api/v1/intel/check');
  assert.equal(requests[0].url.search, '?ip=2606%3A4700%3A%3A1111');
  assert.equal(requests[0].auth, `Bearer ${key}`);
  assert.deepEqual(await client.getFeed({ direction: 'in', limit: 25 }), { count: 0, indicators: [], subnets: [subnet] });
  assert.equal(requests[1].url.pathname, '/api/v1/intel/feed');
  assert.equal(requests[1].url.search, '?direction=in&limit=25');
  await assert.rejects(() => client.getFeed({ limit: 2 }), { status: 429, retryAfter: 60 });
  await assert.rejects(() => client.checkIP('8.8.8.8'));
  assert.ok(!requests.some(({ url }) => url.pathname === '/never'));
  assert.throws(() => client.checkIP('bad input'), /IPv4 or IPv6/);
  assert.throws(() => createIntelClient({ apiKey: key, baseUrl: 'http://example.org' }), /trusted IronLine origin/);
});
