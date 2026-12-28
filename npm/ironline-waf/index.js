import { request } from 'node:http';
import { isIP } from 'node:net';
import { isAbsolute } from 'node:path';

const header = (value) => typeof value === 'string' && value.length <= 8192 ? value : '';
const limit = (value, max) => Number.isInteger(value) && value >= 1 && value <= max;
const keyFormat = /^il_intel_[A-Za-z0-9_-]{43}$/;
const bodyType = /^(?:application\/(?:x-www-form-urlencoded|(?:[a-z0-9.+-]+\+)?json)|text\/plain)(?:\s*;|$)/i;

export function ironlineWaf({ port = 9099, socketPath, timeout = 50, staticPrefixes = [], getPeer, getBody } = {}) {
  if (!limit(timeout, 10000) || !limit(port, 65535) ||
      socketPath !== undefined && (typeof socketPath !== 'string' || !isAbsolute(socketPath)) ||
      !Array.isArray(staticPrefixes) || staticPrefixes.some((prefix) => !/^\/(?:[A-Za-z0-9_-]+\/)+$/.test(prefix)) ||
      getPeer !== undefined && typeof getPeer !== 'function' ||
      getBody !== undefined && typeof getBody !== 'function') throw new TypeError('Invalid IronLine WAF options');
  const connection = socketPath ? { socketPath } : { hostname: '127.0.0.1', port };
  const prefixes = [...staticPrefixes];
  return async function middleware(req, res, next) {
    const uri = req.originalUrl || req.url || '/';
    if (['GET', 'HEAD'].includes(req.method) && /^\/[A-Za-z0-9_./-]+$/.test(uri) &&
        !uri.split('/').some((part) => part === '.' || part === '..') &&
        prefixes.some((prefix) => uri.startsWith(prefix))) return next();
    const denied = await new Promise((resolve) => {
      try {
        const peer = getPeer ? getPeer(req) : req.socket.remoteAddress;
        let raw;
        if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && bodyType.test(req.headers['content-type'] || '') &&
            (!req.headers['content-encoding'] || req.headers['content-encoding'] === 'identity')) {
          raw = getBody ? getBody(req) : req.rawBody;
        }
        const body = Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= 16384 ? raw : undefined;
        const check = request({ ...connection, method: body ? 'POST' : 'GET', path: '/check', agent: false,
          signal: AbortSignal.timeout(timeout),
          headers: {
            'X-Real-IP': typeof peer === 'string' && isIP(peer) ? peer : '',
            'X-Original-URI': header(uri), 'X-Original-Method': header(req.method),
            'X-Original-Host': header(req.headers.host), 'User-Agent': header(req.headers['user-agent']),
            ...(body && { 'Content-Length': body.length })
          } }, (answer) => {
          resolve(answer.statusCode === 403);
          answer.destroy();
        });
        check.on('error', () => resolve(false));
        check.end(body);
      } catch { resolve(false); }
    });
    if (!denied) return next();
    res.statusCode = 403;
    res.end('Forbidden');
  };
}

export function createIntelClient({ apiKey, baseUrl = 'https://ironline.omegaconceptsdesign.com' }) {
  if (typeof apiKey !== 'string' || !keyFormat.test(apiKey)) throw new TypeError('An IronLine Threat Intelligence API key is required');
  const root = new URL(baseUrl);
  if ((root.protocol !== 'https:' && !(root.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(root.hostname))) ||
      root.username || root.password || root.pathname !== '/' || root.search || root.hash) throw new TypeError('Expected a trusted IronLine origin');
  async function get(endpoint, params) {
    const url = new URL(`/api/v1/intel/${endpoint}`, root);
    url.search = new URLSearchParams(params);
    const response = await fetch(url, { headers: { Authorization: `Bearer ${apiKey}`, Accept: 'application/json' },
      redirect: 'error', signal: AbortSignal.timeout(5000) });
    if (!response.ok) {
      await response.body?.cancel();
      throw Object.assign(new Error(`IronLine Threat Intelligence API returned HTTP ${response.status}`), {
        status: response.status, retryAfter: response.headers.has('Retry-After') ? Number(response.headers.get('Retry-After')) : undefined
      });
    }
    return response.json();
  }
  return {
    checkIP(ip) {
      if (typeof ip !== 'string' || !isIP(ip) || ip.includes('%')) throw new TypeError('Expected an IPv4 or IPv6 address');
      return get('check', { ip });
    },
    getFeed({ direction = 'all', limit: count = 500 } = {}) {
      if (!['in', 'out', 'all'].includes(direction) || !limit(count, 500)) throw new TypeError('Invalid threat feed options');
      return get('feed', { direction, limit: String(count) });
    }
  };
}
