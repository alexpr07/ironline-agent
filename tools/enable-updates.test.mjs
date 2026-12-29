import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const bootstrap = await readFile(new URL('enable-updates.sh', import.meta.url), 'utf8');
const hosted = new URL('../../ironline/public/install.sh', import.meta.url);
const heredocs = (script) => [...script.matchAll(/<<'(SHIM|UNIT)'\r?\n([\s\S]+?)\r?\n\1\r?\n/g)]
  .map((match) => [match[1], match[2].replaceAll('\r\n', '\n')]);

test('hosted and standalone installers emit identical shim and units', async (t) => {
  const companion = await readFile(hosted, 'utf8').catch((error) => {
    if (error.code !== 'ENOENT') throw error;
  });
  if (!companion) return t.skip('hosted installer not in this checkout');
  const emitted = heredocs(bootstrap);
  assert.equal(emitted.length, 3);
  assert.deepEqual(heredocs(companion).slice(0, 3), emitted);
  assert.match(emitted[1][1], /^ExecStart=\/usr\/local\/sbin\/ironline-update-check\nTimeoutStartSec=5min$/m);
});

test('shim retries only exact transient control-plane error, preserving final status', async (t) => {
  const tmp = await mkdtemp(join(tmpdir(), 'ironline-retry-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const [[, actual]] = heredocs(bootstrap);
  const shim = actual.replace('/usr/local/sbin/ironline-agent', 'bash "$FIXTURE/agent"')
    .replace('then sleep ', 'then bash "$FIXTURE/sleep" ');
  await writeFile(join(tmp, 'shim'), shim + '\n');
  await writeFile(join(tmp, 'sleep'), 'printf "sleep:%s\\n" "$1" >> "$FIXTURE/trace"\n');
  await writeFile(join(tmp, 'agent'), `set -eu
[[ $# == 1 && $1 == --update ]]
printf 'update\\n' >> "$FIXTURE/trace"
attempts=$(grep -c '^update$' "$FIXTURE/trace")
if [[ $SCENARIO == eventual && $attempts == 3 ]]; then exit 0; fi
case "$SCENARIO" in
  signature) echo 'release signature verification failed' >&2; exit 12 ;;
  rollback) echo 'updated agent unhealthy; previous binary restored and restarted' >&2; exit 13 ;;
  extra) echo 'other output' >&2 ;;
esac
echo '2026/11/02 05:23:00 could not reach the control plane' >&2
exit "$((20 + attempts))"
`);
  for (const [scenario, status, trace] of [
    ['eventual', 0, 'update\nsleep:5\nupdate\nsleep:15\nupdate\n'],
    ['timeout', 23, 'update\nsleep:5\nupdate\nsleep:15\nupdate\n'],
    ['signature', 12, 'update\n'], ['rollback', 13, 'update\n'], ['extra', 21, 'update\n']
  ]) {
    await writeFile(join(tmp, 'trace'), '');
    const result = spawnSync('bash', [join(tmp, 'shim').replaceAll('\\', '/')], {
      env: { ...process.env, FIXTURE: tmp.replaceAll('\\', '/'), SCENARIO: scenario }, encoding: 'utf8', timeout: 5000
    });
    assert.ifError(result.error);
    assert.equal(result.status, status, result.stderr);
    assert.equal(await readFile(join(tmp, 'trace'), 'utf8'), trace);
    if (scenario === 'timeout') assert.equal(result.stderr.split('could not reach the control plane').length - 1, 3);
  }
});
