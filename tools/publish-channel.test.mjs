import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { assertStableProtection, publishChannel } from './publish-channel.mjs';

const epoch = 1_800_000_000;
const week = 7 * 86400;
const tree = 'a'.repeat(40);
const version = '0.6.0';
const arches = ['amd64', 'arm64'];
const labKey = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privateKey, publicKey, pub: publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64'),
    pkcs8: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64') };
};
const hash = (data) => createHash('sha256').update(data).digest('hex');

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'ironline-channel-fixture-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const feedDir = join(root, 'feed'), buildDir = join(root, 'builds');
  await mkdir(feedDir);
  await mkdir(buildDir);
  const beta = labKey(), stable = labKey();
  const writeBuilds = (target) => Promise.all(arches.map((arch) =>
    writeFile(join(buildDir, `ironline-agent-linux-${arch}`), `synthetic ${target} ${arch}`)));
  await writeBuilds(version);
  const opts = { version, sourceTree: tree, feedDir, betaPublicKey: beta.pub, stablePublicKey: stable.pub, now: epoch };
  const publish = (channel, options) => publishChannel({ ...opts, channel, branch: channel === 'stable' ? 'main' : 'beta',
    signingKey: channel === 'stable' ? stable.pkcs8 : beta.pkcs8, publicKey: channel === 'stable' ? stable.pub : beta.pub,
    ...(channel === 'beta' && !options?.refresh ? { buildDir } : {}), ...options });
  const file = (channel, arch, name) => join(feedDir, 'releases', channel, arch, name);
  const read = (channel, arch, name) => readFile(file(channel, arch, name));
  const manifest = async (channel, arch) => JSON.parse(await read(channel, arch, 'manifest.json'));
  return { publish, beta, stable, file, read, manifest, writeBuilds, buildDir };
}

test('promotes signed Beta bytes for both arches, never using a build directory for Stable', async (t) => {
  const f = await fixture(t);
  await assert.rejects(f.publish('stable'), /requires unexpired published Beta/);
  await assert.rejects(f.publish('beta', { refresh: true }), /previously published/);
  assert.deepEqual(await f.publish('beta'), { changed: true });
  await assert.rejects(f.publish('stable', { buildDir: f.buildDir }), /not build artifacts/);
  await rm(f.buildDir, { recursive: true });
  assert.deepEqual(await f.publish('stable', { now: epoch + 5 }), { changed: true });
  for (const arch of arches) {
    const input = await f.read('beta', arch, `ironline-agent-${version}`);
    assert.deepEqual(await f.read('stable', arch, `ironline-agent-${version}`), input);
    for (const channel of ['beta', 'stable']) {
      const raw = await f.read(channel, arch, 'manifest.json');
      const signature = Buffer.from((await f.read(channel, arch, 'manifest.sig')).toString().trim(), 'base64');
      assert.ok(verify(null, raw, f[channel].publicKey, signature));
      assert.equal(verify(null, raw, f[channel === 'beta' ? 'stable' : 'beta'].publicKey, signature), false);
      assert.deepEqual(JSON.parse(raw), { channel, arch, version, sourceTree: tree, sha256: hash(input),
        expires: epoch + week + (channel === 'stable' ? 5 : 0) });
    }
  }
});

test('rejects wrong branch, source tree, signing key, channel pin, invalid version and stale Beta', async (t) => {
  const f = await fixture(t);
  await assert.rejects(f.publish('beta', { branch: 'main' }), /branch/);
  await assert.rejects(f.publish('stable', { branch: 'beta' }), /branch/);
  await assert.rejects(f.publish('beta', { signingKey: f.stable.pkcs8 }), /does not match/);
  await assert.rejects(f.publish('beta', { publicKey: f.stable.pub }), /channel pin/);
  await assert.rejects(f.publish('beta', { stablePublicKey: f.beta.pub }), /distinct/);
  await assert.rejects(f.publish('beta', { version: '0.6.0-rc' }), /identity/);
  await assert.rejects(f.publish('beta', { sourceTree: '../agent' }), /identity/);
  await f.publish('beta');
  await assert.rejects(f.publish('stable', { sourceTree: 'b'.repeat(40) }), /same version and source tree/);
  await assert.rejects(f.publish('stable', { version: '0.6.1' }), /same version and source tree/);
  await assert.rejects(f.publish('stable', { now: epoch + week }), /unexpired published Beta/);
  await assert.rejects(f.publish('stable', { betaPublicKey: labKey().pub }), /manifest signature/);
});

test('rejects tampered manifests and binaries, wrong signed channel/arch, partial history and unexpected feed paths', async (t) => {
  const f = await fixture(t);
  await f.publish('beta');
  const name = `ironline-agent-${version}`;
  const binary = await f.read('beta', 'arm64', name);
  await writeFile(f.file('beta', 'arm64', name), 'tamper');
  await assert.rejects(f.publish('stable'), /binary hash/);
  await writeFile(f.file('beta', 'arm64', name), binary);
  const raw = await f.read('beta', 'arm64', 'manifest.json');
  const oldSig = await f.read('beta', 'arm64', 'manifest.sig');
  await writeFile(f.file('beta', 'arm64', 'manifest.json'), Buffer.concat([raw, Buffer.from(' ')]));
  await assert.rejects(f.publish('stable'), /manifest signature/);
  for (const patch of [{ channel: 'stable' }, { arch: 'amd64' }]) {
    const bad = Buffer.from(JSON.stringify({ ...JSON.parse(raw), ...patch }));
    await writeFile(f.file('beta', 'arm64', 'manifest.json'), bad);
    await writeFile(f.file('beta', 'arm64', 'manifest.sig'), sign(null, bad, f.beta.privateKey).toString('base64'));
    await assert.rejects(f.publish('stable'), /signed manifest fields/);
  }
  await writeFile(f.file('beta', 'arm64', 'manifest.json'), raw);
  await writeFile(f.file('beta', 'arm64', 'manifest.sig'), oldSig);
  const path = dirname(f.file('beta', 'arm64', name));
  const outside = join(f.buildDir, 'moved');
  await rename(path, outside);
  await assert.rejects(f.publish('stable'), /Incomplete beta/);
  await symlink(outside, path, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(f.publish('stable'), /Unexpected entry in release feed/);
});

test('rerun is idempotent, refresh renews the same version only, and published versions cannot be rolled back', async (t) => {
  const f = await fixture(t);
  await f.publish('beta');
  await f.publish('stable');
  assert.deepEqual(await f.publish('beta', { now: epoch + 60 }), { changed: false });
  assert.deepEqual(await f.publish('stable', { now: epoch + 60 }), { changed: false });
  assert.equal((await f.manifest('stable', 'amd64')).expires, epoch + week);
  const original = await f.read('stable', 'arm64', `ironline-agent-${version}`);
  await assert.rejects(f.publish('beta', { sourceTree: 'b'.repeat(40), refresh: true }), /previously published version and source tree/);
  await f.writeBuilds('modified');
  await assert.rejects(f.publish('beta'), /different bytes or source tree/);
  await assert.rejects(f.publish('beta', { refresh: true, buildDir: f.buildDir }), /only accepts existing signed/);
  const renewal = epoch + week + 1;
  await f.publish('beta', { now: renewal, refresh: true });
  await f.publish('stable', { now: renewal + 1, refresh: true });
  assert.equal((await f.manifest('stable', 'amd64')).expires, renewal + 1 + week);
  assert.deepEqual(await f.read('stable', 'arm64', `ironline-agent-${version}`), original);
  const newer = '0.10.0';
  await f.writeBuilds(newer);
  await assert.rejects(f.publish('beta', { version: newer, refresh: true }), /previously published/);
  await f.publish('beta', { version: newer, now: renewal + 2 });
  await assert.rejects(f.publish('stable', { version: newer, now: renewal + 2, refresh: true }), /previously published/);
  await f.publish('stable', { version: newer, now: renewal + 2 });
  assert.deepEqual(await f.read('stable', 'arm64', `ironline-agent-${version}`), original);
  await f.writeBuilds(version);
  await assert.rejects(f.publish('beta', { now: renewal + 2 }), /downgrade/);
});

test('Stable refresh uses its own signed bytes with a newer, expired or unreadable Beta', async (t) => {
  const f = await fixture(t);
  await f.publish('beta');
  await f.publish('stable');
  const prior = await f.read('stable', 'arm64', `ironline-agent-${version}`);
  const next = '0.6.1';
  const nextTree = 'b'.repeat(40);
  await f.writeBuilds(next);
  await f.publish('beta', { version: next, sourceTree: nextTree, now: epoch + 10 });
  await rm(f.buildDir, { recursive: true });
  await f.publish('stable', { refresh: true, now: epoch + week + 10 });
  assert.equal((await f.manifest('stable', 'amd64')).expires, epoch + 2 * week + 10);
  await writeFile(f.file('beta', 'amd64', 'manifest.sig'), 'unreadable Beta');
  await f.publish('stable', { refresh: true, now: epoch + 2 * week + 11 });
  assert.deepEqual(await f.read('stable', 'arm64', `ironline-agent-${version}`), prior);
  await assert.rejects(f.publish('stable', { version: next, sourceTree: nextTree, refresh: true }), /previously published/);
  await writeFile(f.file('stable', 'arm64', `ironline-agent-${version}`), 'tampered Stable');
  await assert.rejects(f.publish('stable', { refresh: true }), /binary hash/);
});

test('Stable environment gate rejects auto-created environments and absent reviewer data', () => {
  const stable = { name: 'stable', can_admins_bypass: false, deployment_branch_policy: { custom_branch_policies: true }, protection_rules: [
    { type: 'required_reviewers', reviewers: [{ type: 'Team', reviewer: { id: 123 } }] }
  ] };
  assert.doesNotThrow(() => assertStableProtection(stable));
  const { can_admins_bypass: _omitted, ...olderResponse } = stable;
  assert.throws(() => assertStableProtection(olderResponse), /required reviewers/);
  assert.throws(() => assertStableProtection(olderResponse, true), /required reviewers/);
  assert.doesNotThrow(() => assertStableProtection(olderResponse, 'true'));
  for (const value of [{}, { ...stable, name: 'beta' }, { ...stable, protection_rules: [] }, { ...stable, can_admins_bypass: true },
    { ...stable, can_admins_bypass: null },
    { ...stable, deployment_branch_policy: null },
    { ...stable, protection_rules: [{ type: 'required_reviewers', reviewers: [] }] }]) {
    assert.throws(() => assertStableProtection(value, 'true'), /required reviewers/);
  }
});
