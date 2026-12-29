import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { lstat, mkdir, open, readdir, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const arches = ['amd64', 'arm64'];
const versionPattern = /^(?:0|[1-9]\d{0,8})(?:\.(?:0|[1-9]\d{0,8})){2}$/;
const treePattern = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const hashPattern = /^[a-f0-9]{64}$/;
const lifetime = 7 * 86400;
const binaryLimit = 32 << 20;
const ed25519SPKI = Buffer.from('302a300506032b6570032100', 'hex');

const assert = (valid, message) => { if (!valid) throw new Error(message); };
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const compare = (x, y) => x.split('.').map((part, i) => Number(part) - Number(y.split('.')[i])).find(Boolean) || 0;
const numericVersion = (version) => typeof version === 'string' && !/\s/.test(version) && versionPattern.test(version);
const sha = (input, pattern) => typeof input === 'string' && !/\s/.test(input) && pattern.test(input);

function base64(input, length, name) {
  const bytes = typeof input === 'string' && input.length <= 256 ? Buffer.from(input, 'base64') : Buffer.alloc(0);
  assert(bytes.length === length && bytes.toString('base64') === input, `Invalid ${name}`);
  return bytes;
}

function publicEd25519(bytes) {
  return createPublicKey({ key: Buffer.concat([ed25519SPKI, bytes]), format: 'der', type: 'spki' });
}

function privateEd25519(input, pinned) {
  const der = base64(input, 48, 'Ed25519 PKCS8 signing key');
  let key;
  try {
    key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  } catch {
    throw new Error('Invalid Ed25519 PKCS8 signing key');
  } finally {
    der.fill(0);
  }
  const actual = createPublicKey(key).export({ format: 'der', type: 'spki' });
  assert(key.asymmetricKeyType === 'ed25519' && actual.equals(Buffer.concat([ed25519SPKI, pinned])),
    'Signing key does not match the pinned channel key');
  return key;
}

async function info(path) {
  return lstat(path).catch((err) => { if (err.code !== 'ENOENT') throw err; });
}

async function directory(input) {
  assert(typeof input === 'string' && input.length > 0, 'Release directory is required');
  const path = resolve(input);
  assert((await lstat(path)).isDirectory() && await realpath(path) === path, 'Release directory must not use symlinks');
  return path;
}

async function listFeed(dir, levels = []) {
  const state = await info(dir);
  if (!state) return;
  assert(state.isDirectory(), 'Unexpected feed directory or symlink');
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    const [root, channel] = levels;
    if (!root && entry.name === '.git' && entry.isDirectory()) continue;
    if (levels.length < 3) {
      const allowed = !root ? ['releases'] : !channel ? ['beta', 'stable'] : arches;
      assert(entry.isDirectory() && allowed.includes(entry.name), 'Unexpected entry in release feed');
      await listFeed(path, [...levels, entry.name]);
    } else {
      assert(entry.isFile() && (['manifest.json', 'manifest.sig'].includes(entry.name) ||
        entry.name.startsWith('ironline-agent-') && numericVersion(entry.name.slice('ironline-agent-'.length))),
      'Unexpected file or symlink in release feed');
    }
  }
}

async function read(path, maximum, optional = false) {
  const state = await info(path);
  if (!state && optional) return null;
  assert(state?.isFile() && state.size > 0 && state.size <= maximum, 'Missing or invalid release file');
  const f = await open(path, 'r');
  try {
    const bytes = Buffer.alloc(state.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await f.read(bytes, offset, bytes.length - offset, null);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    assert(offset === state.size, 'Release file changed during read');
    return bytes.subarray(0, offset);
  } finally {
    await f.close();
  }
}

async function published(feed, channel, key) {
  const result = new Map();
  for (const arch of arches) {
    const dir = join(feed, 'releases', channel, arch);
    const raw = await read(join(dir, 'manifest.json'), 4096, true);
    const encoded = await read(join(dir, 'manifest.sig'), 256, true);
    if (!raw && !encoded) {
      assert(!(await info(dir)) || !(await readdir(dir)).length, 'Missing signed history in release feed');
      continue;
    }
    assert(raw && encoded && verify(null, raw, key, base64(encoded.toString().trim(), 64, 'manifest signature')),
      `Invalid ${channel} manifest signature (${arch})`);
    let manifest;
    try { manifest = JSON.parse(raw); } catch { throw new Error('Invalid signed manifest JSON'); }
    assert(manifest?.channel === channel && manifest.arch === arch && numericVersion(manifest.version) &&
      sha(manifest.sourceTree, treePattern) && sha(manifest.sha256, hashPattern) &&
      Number.isSafeInteger(manifest.expires) && manifest.expires > 0, 'Invalid signed manifest fields');
    const name = `ironline-agent-${manifest.version}`;
    const data = await read(join(dir, name), binaryLimit);
    assert(hash(data) === manifest.sha256, `Invalid ${channel} binary hash (${arch})`);
    for (const file of await readdir(dir)) {
      if (file.startsWith('ironline-agent-')) {
        assert(compare(file.slice('ironline-agent-'.length), manifest.version) <= 0, 'Feed contains a newer immutable version');
      }
    }
    result.set(arch, { manifest, data });
  }
  assert(result.size === 0 || result.size === arches.length, `Incomplete ${channel} channel`);
  if (result.size !== 0) {
    const a = result.get('amd64').manifest, b = result.get('arm64').manifest;
    assert(a.version === b.version && a.sourceTree === b.sourceTree && a.expires === b.expires, `Mismatched ${channel} manifests`);
  }
  return result;
}

async function write(path, bytes) {
  const tmp = `${path}.tmp`;
  await writeFile(tmp, bytes, { flag: 'wx', mode: 0o644 });
  try { await rename(tmp, path); } finally { await rm(tmp, { force: true }); }
}

export function assertStableProtection(environment, reviewed) {
  assert(environment?.name === 'stable' && environment.deployment_branch_policy?.custom_branch_policies === true &&
    (environment.can_admins_bypass === false || !Object.hasOwn(environment, 'can_admins_bypass') && reviewed === 'true') &&
    Array.isArray(environment.protection_rules) && environment.protection_rules.some((rule) =>
      rule.type === 'required_reviewers' && Array.isArray(rule.reviewers) && rule.reviewers.some(({ type, reviewer }) =>
        ['User', 'Team'].includes(type) && Number.isSafeInteger(reviewer?.id) && reviewer.id > 0)),
  'Stable requires a preconfigured environment with branch restrictions, required reviewers, and no administrator bypass');
}

export async function publishChannel({ channel, branch, version, sourceTree, feedDir, buildDir,
  signingKey, publicKey, betaPublicKey, stablePublicKey, refresh = false, now = Math.floor(Date.now() / 1000) }) {
  assert((channel === 'beta' && branch === 'beta') || (channel === 'stable' && branch === 'main'), 'Channel cannot publish from this branch');
  assert(numericVersion(version) && sha(sourceTree, treePattern) && typeof refresh === 'boolean' &&
    Number.isSafeInteger(now) && now > 0 && now <= Number.MAX_SAFE_INTEGER - lifetime, 'Invalid release identity');
  assert(!refresh || !buildDir, 'Manual refresh only accepts existing signed channel binaries');
  assert(channel !== 'stable' || !buildDir, 'Stable only accepts published Beta binaries, not build artifacts');
  const betaPin = base64(betaPublicKey, 32, 'pinned Beta public key'), stablePin = base64(stablePublicKey, 32, 'pinned Stable public key');
  assert(!betaPin.equals(stablePin), 'Beta and Stable must use distinct public keys');
  const expected = channel === 'beta' ? betaPin : stablePin;
  assert(base64(publicKey, 32, 'environment release public key').equals(expected), 'Environment release public key does not match its channel pin');
  const key = privateEd25519(signingKey, expected);
  const feed = await directory(feedDir);
  const releases = join(feed, 'releases');
  if (refresh) {
    const root = await info(releases);
    assert(!root || root.isDirectory(), 'Unexpected feed directory or symlink');
    await listFeed(join(releases, channel), ['releases', channel]);
  } else {
    await listFeed(feed);
  }
  const previous = await published(feed, channel, publicEd25519(expected));
  if (refresh) {
    const prior = previous.get('amd64')?.manifest;
    assert(prior?.version === version && prior.sourceTree === sourceTree, 'Manual refresh requires the previously published version and source tree');
  }
  const beta = !refresh && channel === 'stable' ? await published(feed, 'beta', publicEd25519(betaPin)) : null;
  const staged = !refresh && channel === 'beta' ? await directory(buildDir) : null;
  const pending = [];
  for (const arch of arches) {
    let data;
    if (refresh) {
      data = previous.get(arch).data;
    } else if (beta) {
      const signed = beta.get(arch);
      assert(signed?.manifest.version === version && signed.manifest.sourceTree === sourceTree &&
        signed.manifest.expires > now, `Stable requires unexpired published Beta for the same version and source tree (${arch})`);
      data = signed.data;
    } else {
      data = await read(join(staged, `ironline-agent-linux-${arch}`), binaryLimit);
    }
    const checksum = hash(data), existing = previous.get(arch);
    if (existing) {
      const old = existing.manifest;
      assert(compare(version, old.version) >= 0, 'Refusing a version downgrade');
      if (version === old.version) {
        assert(sourceTree === old.sourceTree && checksum === old.sha256, 'Published version has different bytes or source tree');
      }
    }
    const dir = join(feed, 'releases', channel, arch);
    const filename = join(dir, `ironline-agent-${version}`);
    const original = await read(filename, binaryLimit, true);
    assert(!original || original.equals(data), 'Refusing to overwrite a published binary');
    if (existing?.manifest.version === version && !refresh) continue;
    const expires = now + lifetime;
    const raw = Buffer.from(`${JSON.stringify({ channel, version, arch, sha256: checksum, expires, sourceTree })}\n`);
    const signature = `${sign(null, raw, key).toString('base64')}\n`;
    pending.push({ dir, filename, original, data, raw, signature });
  }
  for (const entry of pending) {
    await mkdir(entry.dir, { recursive: true });
    if (!entry.original) await writeFile(entry.filename, entry.data, { flag: 'wx', mode: 0o644 });
    await write(join(entry.dir, 'manifest.json'), entry.raw);
    await write(join(entry.dir, 'manifest.sig'), entry.signature);
  }
  return { changed: pending.length > 0 };
}

async function main() {
  if (process.argv[2] === '--check-stable-environment' && process.argv.length === 3) {
    const chunks = [];
    let length = 0;
    for await (const chunk of process.stdin) {
      length += chunk.length;
      assert(length <= 131072, 'Invalid GitHub environment response');
      chunks.push(chunk);
    }
    assertStableProtection(JSON.parse(Buffer.concat(chunks)), process.env.STABLE_POLICY_REVIEWED);
    return;
  }
  assert(process.argv.length === 7 || process.argv.length === 8, 'Usage: publish-channel.mjs CHANNEL BRANCH VERSION SOURCE_TREE FEED [BUILDS]');
  const [channel, branch, version, sourceTree, feedDir, buildDir] = process.argv.slice(2);
  const { RELEASE_SIGNING_KEY, RELEASE_PUBLIC_KEY, BETA_PUBLIC_KEY, STABLE_PUBLIC_KEY, GITHUB_EVENT_NAME } = process.env;
  delete process.env.RELEASE_SIGNING_KEY;
  assert(GITHUB_EVENT_NAME === 'push' || GITHUB_EVENT_NAME === 'workflow_dispatch', 'Unexpected release event');
  await publishChannel({ channel, branch, version, sourceTree, feedDir, buildDir, signingKey: RELEASE_SIGNING_KEY,
    publicKey: RELEASE_PUBLIC_KEY, betaPublicKey: BETA_PUBLIC_KEY, stablePublicKey: STABLE_PUBLIC_KEY, refresh: GITHUB_EVENT_NAME === 'workflow_dispatch' });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(err.code ? `Release filesystem operation failed (${err.code})` : err.message);
    process.exitCode = 1;
  });
}
