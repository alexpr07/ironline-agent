import { createServer, request } from 'node:http';
import { pathToFileURL } from 'node:url';

const singleIP = (value) => typeof value === 'string' ? value.trim().split(',').at(-1).trim() : '';
const value = (raw) => typeof raw === 'string' && raw.length < 8192 ? raw : '';

export function wafDenied(req, { peer = req.socket.remoteAddress, uri = req.url, method = req.method,
  host = req.headers.host, body } = {}) {
  return new Promise((resolve) => {
    const payload = Buffer.isBuffer(body) && body.length <= 16384 ? body : null;
    try {
      const check = request({
        hostname: '127.0.0.1', port: 9099, path: '/check', agent: false, method: payload ? 'POST' : 'GET',
        signal: AbortSignal.timeout(50),
        headers: {
          'X-Real-IP': value(peer), 'X-Original-URI': value(uri), 'X-Original-Method': value(method),
          'X-Original-Host': value(host), 'User-Agent': value(req.headers['user-agent']),
          ...(payload ? { 'Content-Length': payload.length } : {})
        }
      }, (res) => { res.resume(); resolve(res.statusCode === 403); });
      check.on('error', () => resolve(false));
      check.end(payload || undefined);
    } catch { resolve(false); }
  });
}

export async function wafMiddleware(req, res, next) {
  if (await wafDenied(req, { body: req.rawBody })) { res.writeHead(403).end(); return; }
  next();
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  createServer(async (req, res) => {
    if (req.url !== '/check') { res.writeHead(404).end(); return; }
    const denied = await wafDenied(req, {
      peer: singleIP(req.headers['x-real-ip'] || req.headers['x-forwarded-for']),
      uri: req.headers['x-forwarded-uri'], method: req.headers['x-forwarded-method'],
      host: req.headers['x-original-host'] || req.headers['x-forwarded-host']
    });
    res.writeHead(denied ? 403 : 200, { 'Cache-Control': 'no-store' }).end();
  }).listen(9100, '127.0.0.1');
}
