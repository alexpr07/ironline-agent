import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renew } from './renew.mjs';

const now = 1_800_000_000;
const window = 72 * 3600;
const commit = 'a'.repeat(40);

function fixture({ beta = window + 1, stable = window, busy = {}, changes = {} } = {}) {
  const commands = [], reads = [];
  const gh = (args) => {
    commands.push(args);
    if (args[1]?.endsWith('/git/ref/heads/release-feed')) return JSON.stringify({ object: { sha: commit } });
    if (args[0] === 'api') {
      assert.equal(args[2], 'GET');
      assert.ok(args[3].endsWith('/actions/workflows/channels.yml/runs'));
      const branch = args.find((v) => v.startsWith('branch=')).slice(7);
      const status = args.find((v) => v.startsWith('status=')).slice(7);
      return JSON.stringify({ total_count: busy[branch] === status ? 1 : 0 });
    }
    assert.deepEqual(args.slice(0, -1), ['workflow', 'run', 'channels.yml', '--repo', 'alexpr07/ironline-agent', '--ref']);
    return '';
  };
  const fetcher = async (url, opts) => {
    assert.equal(opts.redirect, 'error');
    const match = new RegExp(`^https://raw\\.githubusercontent\\.com/alexpr07/ironline-agent/${commit}/releases/(beta|stable)/(amd64|arm64)/manifest\\.json$`).exec(url);
    assert.ok(match);
    const [, channel, arch] = match;
    reads.push(`${channel}/${arch}`);
    const offset = channel === 'beta' ? beta : stable;
    const patch = changes[`${channel}/${arch}`];
    if (offset === null || patch === null) return new Response(null, { status: 404 });
    return Response.json({ channel, arch, version: '0.6.0', sourceTree: 'b'.repeat(40), sha256: 'c'.repeat(64),
      expires: now + offset, ...patch });
  };
  return { run: () => renew({ gh, fetcher, now }), reads, dispatch: () =>
    commands.filter((args) => args[0] === 'workflow').map((args) => args.at(-1)) };
}

test('checks each architecture and requests only due or expired releases, across the inclusive boundary', async () => {
  const x = fixture();
  assert.deepEqual(await x.run(), { beta: 'not due', stable: 'refresh requested' });
  assert.deepEqual(x.reads, ['beta/amd64', 'beta/arm64', 'stable/amd64', 'stable/arm64']);
  assert.deepEqual(x.dispatch(), ['main']);
  const y = fixture({ beta: -1, stable: null });
  assert.deepEqual(await y.run(), { beta: 'refresh requested', stable: 'not published' });
  assert.deepEqual(y.dispatch(), ['beta']);
});

test('skips duplicate workflow dispatches including Stable waiting for approval', async () => {
  for (const status of ['waiting', 'pending', 'requested', 'queued', 'in_progress']) {
    const x = fixture({ beta: 0, busy: { main: status } });
    assert.deepEqual(await x.run(), { beta: 'refresh requested', stable: 'refresh or publication already active' });
    assert.deepEqual(x.dispatch(), ['beta']);
  }
});

test('invalid or mismatched feeds never dispatch that channel or prevent independent renewal', async () => {
  for (const changes of [null, { version: '0.6.1' }, { version: '0.6.0-rc' }, { channel: 'stable' },
    { arch: 'amd64' }, { expires: now + 60 }, { sourceTree: 'd'.repeat(40) }]) {
    const x = fixture({ beta: 0, changes: { 'beta/arm64': changes } });
    const { beta, stable } = await x.run();
    assert.match(beta.message, /Invalid arm64 manifest|Mismatched architecture manifests/);
    assert.equal(stable, 'refresh requested');
    assert.deepEqual(x.dispatch(), ['main']);
  }
});
