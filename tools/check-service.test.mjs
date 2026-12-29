import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { test } from 'node:test';
import { checkService } from './check-service.mjs';

const site = 'https://ironline.omegaconceptsdesign.com';

function serviceFixture({ badSignature, stale, lag = 0, archMismatch, malformed, badAuth, version = '0.6.1' } = {}) {
  const pair = Object.fromEntries(['stable', 'beta'].map((channel) => [channel, generateKeyPairSync('ed25519')]));
  const revision = 'a'.repeat(40);
  let time = 1_800_000_000_000, sums = 0;
  const names = ['amd64', 'arm64'];
  const hex = (arch) => (arch === 'amd64' ? 'c' : 'd').repeat(64);
  const manifest = (channel, arch) => JSON.stringify({ channel, arch, version, sha256: hex(arch),
    sourceTree: (archMismatch && arch === 'arm64' ? 'b' : 'a').repeat(40),
    expires: 1_800_000_000 + (stale ? 86400 : 3 * 86400) });
  const fetcher = async (url, opts) => {
    assert.equal(opts.method, 'GET');
    assert.equal(opts.redirect, 'manual');
    assert.equal(opts.headers.Authorization, undefined);
    if (url === `${site}/api/me`) return new Response(null, { status: 204 });
    if (url === `${site}/api/health`) return new Response(null, { status: badAuth ? 200 : 401 });
    if (url === `${site}/downloads/SHA256SUMS`) {
      sums++;
      const lines = names.map((arch) => `${hex(arch)} *ironline-agent-linux-${arch}`);
      return new Response([...lines, ...(malformed ? [lines[0]] : [])].join('\n'), {
        headers: { 'X-IronLine-Version': sums <= lag ? '0.6.0' : version }
      });
    }
    if (url === 'https://api.github.com/repos/alexpr07/ironline-agent/git/ref/heads/release-feed') return Response.json({ object: { sha: revision } });
    const [channel, arch, file] = /^https:\/\/raw\.githubusercontent\.com\/alexpr07\/ironline-agent\/[a]{40}\/releases\/(stable|beta)\/(amd64|arm64)\/(manifest\.(?:json|sig))$/.exec(url)?.slice(1) || [];
    assert.ok(channel);
    const body = manifest(channel, arch);
    if (file === 'manifest.json') return new Response(body);
    return new Response(sign(null, Buffer.from(badSignature && channel === 'beta' && arch === 'arm64' ? `${body}\n` : body),
      pair[channel].privateKey).toString('base64'));
  };
  return { run: () => checkService(fetcher, { pin: (channel) => pair[channel].publicKey,
    now: () => time, wait: (ms) => { time += ms; } }), checksumReads: () => sums };
}

test('independent service check verifies both signed channels and retries temporary propagation mismatch', async () => {
  const current = serviceFixture();
  await current.run();
  assert.equal(current.checksumReads(), 1);
  const settling = serviceFixture({ lag: 2 });
  await settling.run();
  assert.equal(settling.checksumReads(), 3);
});

test('service check rejects auth exposure, tampering, stale/split releases, malformed sums and persistent lag', async () => {
  for (const [broken, message] of [
    [{ badAuth: true }, /Health access check returned/], [{ badSignature: true }, /signature is invalid/],
    [{ stale: true }, /expires within 24 hours/], [{ archMismatch: true }, /architecture manifests disagree/],
    [{ version: '01.2.3' }, /metadata is invalid/], [{ malformed: true }, /duplicated or malformed/],
    [{ lag: Infinity }, /after the propagation window/]
  ]) await assert.rejects(serviceFixture(broken).run(), message);
});

test('standalone check loads both public pins from the agent repository', async () => {
  const requests = [];
  const fetcher = async (url) => {
    requests.push(url);
    if (url === `${site}/api/me`) return new Response(null, { status: 204 });
    if (url === `${site}/api/health`) return new Response(null, { status: 401 });
    return new Response(null, { status: 503 });
  };
  await assert.rejects(checkService(fetcher), /Release feed revision returned an unexpected status/);
  assert.equal(requests.length, 3);
});
