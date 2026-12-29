import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, randomUUID } from 'node:crypto';
import { lstat, mkdtemp, readFile, readdir, realpath, rm, rmdir } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { configureChannels, privateDirectory } from './configure-channels.mjs';

function ghFixture({ repo = 'alexpr07/ironline-agent', account = 'alexpr07', initialEnvironment, initialVariable,
  initialSecret, failPath } = {}) {
  const calls = [], writes = [], environments = new Map(), branches = new Map(), variables = new Map(), secretPins = new Map();
  if (initialEnvironment) environments.set(initialEnvironment, {});
  if (initialVariable) variables.set(initialVariable, 'set');
  const gh = (args, input) => {
    calls.push(args);
    const [kind, action, name] = args;
    if (kind === 'repo') return JSON.stringify({ nameWithOwner: repo, url: `https://github.com/${repo}` });
    if (kind === 'api') {
      assert.equal(args[args.indexOf('--hostname') + 1], 'github.com');
      if (args.includes('--paginate')) {
        const path = args.at(-1).split('?')[0];
        if (path.endsWith('/environments')) return JSON.stringify([{ environments: [...environments.keys()].map((name) => ({ name })) }]);
        if (path.endsWith('/deployment-branch-policies')) return JSON.stringify([{ branch_policies: [branches.get(path)] }]);
        if (path.endsWith('/actions/variables')) return JSON.stringify([{ variables: [...variables.keys()].map((name) => ({ name })) }]);
        if (path.endsWith('/actions/secrets')) return JSON.stringify([{ secrets: initialSecret ? [{ name: initialSecret }] : [] }]);
        assert.fail(`Unexpected list path ${path}`);
      }
      const method = args[args.indexOf('--method') + 1], path = args[args.indexOf('--method') + 2];
      if (method === 'GET') {
        if (path === 'user') return JSON.stringify({ login: account });
        if (path.startsWith('users/')) return JSON.stringify({ type: 'User', login: path.slice(6), id: 31 });
        const key = path.split('/').at(-1);
        const env = environments.get(key);
        return JSON.stringify({
          name: key, deployment_branch_policy: env.deployment_branch_policy,
          protection_rules: [{ type: 'required_reviewers', prevent_self_review: env.prevent_self_review,
            reviewers: env.reviewers.map(({ type, id }) => ({ type, reviewer: { id } })) }]
        });
      }
      if (path === failPath) throw new Error('fixture write failed');
      const data = JSON.parse(input);
      writes.push({ kind, method, path, data });
      if (method === 'PUT') environments.set(path.split('/').at(-1), data);
      else branches.set(path, data);
      return '{}';
    }
    assert.equal(action, 'set');
    assert.equal(args[args.indexOf('--repo') + 1], 'github.com/alexpr07/ironline-agent');
    const channel = args.includes('--env') ? args[args.indexOf('--env') + 1] : undefined;
    writes.push({ kind, name, channel });
    if (kind === 'secret') {
      assert.equal(name, 'RELEASE_SIGNING_KEY');
      assert.equal(args.includes('--body'), false);
      assert.equal(Buffer.isBuffer(input), true);
      const key = createPrivateKey({ key: Buffer.from(input.toString(), 'base64'), format: 'der', type: 'pkcs8' });
      assert.equal(key.asymmetricKeyType, 'ed25519');
      secretPins.set(channel, createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64'));
    } else if (!channel) {
      variables.set(name, args[args.indexOf('--body') + 1]);
    } else {
      assert.equal(name, 'RELEASE_PUBLIC_KEY');
      assert.equal(args[args.indexOf('--body') + 1], secretPins.get(channel));
    }
    return '';
  };
  return { gh, calls, writes, variables, secretPins, environments };
}

async function temp(t) {
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'ironline-provision-fixture-')));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test('Windows creates and verifies an empty private NTFS directory and rejects reuse', { skip: process.platform !== 'win32' }, async (t) => {
  const path = join(homedir(), `ironline-keys-acl-test-${randomUUID()}`);
  await assert.rejects(lstat(path), { code: 'ENOENT' });
  await assert.rejects(privateDirectory(`${path}\\child`), /directly under/);
  await assert.rejects(privateDirectory('ironline-keys-relative'), /absolute/);
  assert.equal(await privateDirectory(path), path);
  const created = await lstat(path, { bigint: true });
  t.after(async () => {
    const current = await lstat(path, { bigint: true });
    assert.ok(current.isDirectory() && !current.isSymbolicLink() && current.dev === created.dev && current.ino === created.ino);
    await rmdir(path);
  });
  assert.ok(created.isDirectory() && !created.isSymbolicLink());
  assert.deepEqual(await readdir(path), []);
  await assert.rejects(privateDirectory(path), /Use a new local folder/);
  assert.deepEqual(await readdir(path), []);
});

test('operator preflight only reads and fails closed on the wrong repository or existing configuration', async () => {
  const ready = ghFixture();
  assert.deepEqual(await configureChannels({}, ready), { checked: true });
  assert.equal(ready.writes.length, 0);
  for (const options of [{ repo: 'somebody/ironline-agent' }, { initialEnvironment: 'stable' },
    { initialVariable: 'BETA_PUBLIC_KEY' }, { initialSecret: 'RELEASE_SIGNING_KEY' }]) {
    const f = ghFixture(options);
    await assert.rejects(configureChannels({ apply: true, reviewer: 'reviewer' }, f), /Run from|Existing release/);
    assert.equal(f.writes.length, 0);
  }
});

test('explicit provisioning sets branch-only policies, independent approval and scoped secrets via stdin', async (t) => {
  const dir = await temp(t), f = ghFixture();
  const result = await configureChannels({ apply: true, reviewer: 'reviewer', directory: dir },
    { ...f, ...(process.platform === 'win32' ? { inspectDirectory: async (path) => path } : {}) });
  assert.deepEqual(Object.keys(result.fingerprints), ['beta', 'stable']);
  for (const channel of ['beta', 'stable']) {
    const file = join(dir, `${channel}.pkcs8.der`);
    if (process.platform !== 'win32') assert.equal((await lstat(file)).mode & 0o777, 0o600);
    const raw = Buffer.from((await readFile(join(dir, `${channel}.pub`), 'utf8')).trim(), 'base64');
    assert.equal(result.fingerprints[channel], createHash('sha256').update(raw).digest('hex'));
    assert.equal(f.secretPins.get(channel), raw.toString('base64'));
    assert.equal(f.variables.get(`${channel.toUpperCase()}_PUBLIC_KEY`), raw.toString('base64'));
    const env = f.environments.get(channel);
    assert.equal(env.can_admins_bypass, false);
    assert.deepEqual(env.deployment_branch_policy, { protected_branches: false, custom_branch_policies: true });
  }
  assert.notEqual(result.fingerprints.beta, result.fingerprints.stable);
  assert.deepEqual(f.writes.filter(({ method }) => method === 'POST').map(({ data }) => data), [
    { name: 'beta', type: 'branch' }, { name: 'main', type: 'branch' }
  ]);
  assert.equal(f.environments.get('stable').prevent_self_review, true);
  assert.deepEqual(f.environments.get('stable').reviewers, [{ type: 'User', id: 31 }]);
  assert.deepEqual(f.writes.at(-1), { kind: 'variable', name: 'STABLE_POLICY_REVIEWED', channel: undefined });
  assert.equal(f.variables.get('STABLE_POLICY_REVIEWED'), 'true');
  const cleanRemote = ghFixture();
  await assert.rejects(configureChannels({ apply: true, reviewer: 'reviewer', directory: dir },
    { ...cleanRemote, inspectDirectory: async (path) => path }), /files already exist/);
  assert.deepEqual(cleanRemote.writes, []);
});

test('self-review needs the authenticated owner, and partial failure never sets the attestation', async (t) => {
  const dir = await temp(t);
  const guild = { apply: true, allowSelfReview: true, directory: dir };
  const denied = ghFixture({ account: 'different-admin' });
  await assert.rejects(configureChannels({ ...guild, reviewer: 'reviewer' }, denied), /repository owner/);
  await assert.rejects(configureChannels({ ...guild, reviewer: 'alexpr07' },
    { ...denied, inspectDirectory: async (path) => path }), /authenticated repository owner/);
  assert.deepEqual(await readdir(dir), []);
  assert.deepEqual(denied.writes, []);

  const f = ghFixture({ failPath: 'repos/alexpr07/ironline-agent/environments/stable/deployment-branch-policies' });
  await assert.rejects(configureChannels({ ...guild, reviewer: 'alexpr07' },
    { ...f, inspectDirectory: async (path) => path }), /partial.*fixture write failed/);
  assert.equal(f.environments.get('stable').prevent_self_review, false);
  assert.deepEqual(f.environments.get('stable').reviewers, [{ type: 'User', id: 31 }]);
  assert.equal(f.variables.has('STABLE_POLICY_REVIEWED'), false);
  assert.equal((await readdir(dir)).length, 4, 'offline keys retained for operator recovery');
});
