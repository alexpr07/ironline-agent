import { createPublicKey, verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

const origin = 'https://ironline.omegaconceptsdesign.com';
const repo = 'alexpr07/ironline-agent';
const architectures = ['amd64', 'arm64'];
const channels = ['stable', 'beta'];
const propagation = 300_000;
const expirationFloor = 86_400;
const version = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;
const tag = /^[a-f0-9]{40}$/;
const hash = /^[a-f0-9]{64}$/;
const match = (pattern, value) => typeof value === 'string' && value === value.trim() && pattern.test(value);
const releaseVersion = (value) => match(version, value);
class ServiceCheckError extends Error {}
const requireCheck = (condition, message) => { if (!condition) throw new ServiceCheckError(message); };

async function localPin(channel) {
  const encoded = (await readFile(new URL(`../keys/${channel}.pub`, import.meta.url), 'utf8')).trim();
  const raw = Buffer.from(encoded, 'base64');
  requireCheck(raw.length === 32 && raw.toString('base64') === encoded, 'Invalid checked-in release key.');
  return createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]),
    format: 'der', type: 'spki' });
}

async function read(response, limit, label) {
  requireCheck(response.body && Number(response.headers.get('Content-Length')) <= limit, `${label} is missing or oversized.`);
  const parts = [];
  const reader = response.body.getReader();
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel();
      throw new ServiceCheckError(`${label} is oversized.`);
    }
    parts.push(value);
  }
  return Buffer.concat(parts, size);
}

export async function checkService(fetcher = fetch, { pin = localPin, now = Date.now, wait = delay } = {}) {
  const get = async (url, status, label) => {
    let response;
    try {
      response = await fetcher(url, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(10000),
        headers: { 'User-Agent': 'IronLine-Service-Check', 'Cache-Control': 'no-cache' } });
    } catch { throw new ServiceCheckError(`${label} request failed.`); }
    requireCheck(response.status === status, `${label} returned an unexpected status.`);
    return response;
  };
  async function json(response, size, label) {
    try { return JSON.parse(await read(response, size, label)); }
    catch { throw new ServiceCheckError(`${label} is unreadable.`); }
  }
  for (const [path, status, label] of [['/api/me', 204, 'Anonymous session check'], ['/api/health', 401, 'Health access check']]) {
    await (await get(origin + path, status, label)).body?.cancel();
  }
  const keys = Object.fromEntries(await Promise.all(channels.map(async (channel) => [channel, await pin(channel)])));
  const deadline = now() + propagation;
  const refURL = `https://api.github.com/repos/${repo}/git/ref/heads/release-feed`;
  while (true) {
    const ref = await json(await get(refURL, 200, 'Release feed revision'), 8192, 'Release feed revision');
    const revision = ref?.object?.sha;
    requireCheck(match(tag, revision), 'Invalid release feed revision.');
    const [stable] = await Promise.all(channels.map(async (channel) => {
      const manifests = await Promise.all(architectures.map(async (arch) => {
        const base = `https://raw.githubusercontent.com/${repo}/${revision}/releases/${channel}/${arch}`;
        const label = `${channel} ${arch} manifest`;
        const [raw, encoded] = await Promise.all([
          get(`${base}/manifest.json`, 200, label).then((response) => read(response, 4096, label)),
          get(`${base}/manifest.sig`, 200, `${label} signature`).then((response) => read(response, 256, `${label} signature`))
        ]);
        const text = encoded.toString('utf8').trim(), signature = Buffer.from(text, 'base64');
        requireCheck(signature.length === 64 && signature.toString('base64') === text && verify(null, raw, keys[channel], signature),
          `${label} signature is invalid.`);
        let manifest;
        try { manifest = JSON.parse(raw); } catch { throw new ServiceCheckError(`${label} is unreadable.`); }
        requireCheck(manifest?.channel === channel && manifest.arch === arch && releaseVersion(manifest.version) &&
          match(tag, manifest.sourceTree) && match(hash, manifest.sha256) && Number.isSafeInteger(manifest.expires),
        `${label} metadata is invalid.`);
        requireCheck(manifest.expires > now() / 1000 + expirationFloor, `${label} expires within 24 hours or is expired.`);
        return manifest;
      }));
      requireCheck(['version', 'sourceTree', 'expires'].every((key) => manifests[0][key] === manifests[1][key]),
        `${channel} architecture manifests disagree.`);
      return manifests;
    }));
    const sums = await get(`${origin}/downloads/SHA256SUMS`, 200, 'Public checksums');
    const version = sums.headers.get('X-IronLine-Version');
    const entries = (await read(sums, 8192, 'Public checksums')).toString().split(/\r?\n/);
    requireCheck(releaseVersion(version), 'Public checksum release version is missing or invalid.');
    const hashes = architectures.map((arch) => {
      const filename = `ironline-agent-linux-${arch}`;
      const lines = entries.filter((line) => line.endsWith(` *${filename}`) || line.endsWith(`  ${filename}`));
      const digest = lines.length === 1 ? lines[0].slice(0, 64) : '';
      requireCheck(match(hash, digest) && new RegExp(`^[a-f0-9]{64} (?:\\*| )${filename}$`).test(lines[0]),
        'Public checksums are missing, duplicated or malformed.');
      return digest;
    });
    if (version === stable[0].version && hashes.every((digest, index) => digest === stable[index].sha256)) return;
    const remaining = deadline - now();
    requireCheck(remaining > 0, 'Public checksums do not match the signed Stable release after the propagation window.');
    await wait(Math.min(30_000, remaining));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    await checkService();
    console.log('Public service access and both signed release channels verified.');
  } catch (error) {
    console.error(error instanceof ServiceCheckError ? error.message : 'Public service check failed.');
    process.exitCode = 1;
  }
}
