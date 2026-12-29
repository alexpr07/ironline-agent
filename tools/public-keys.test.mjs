import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

const fingerprints = {
  stable: '7a07324792e489d0fadfb9e88413e6d7c4b8f0fc72f1b9c9c4d1bb494118ea43',
  beta: 'cc627cda6149b6712ebdaba5d443d832514dbf9755fedc243ec0ebaecc7e1fc7'
};

test('public pins are canonical base64 and match the documented fingerprints and hosted copies', async () => {
  const readme = await readFile(new URL('../README.md', import.meta.url), 'utf8');
  const hosted = await readFile(new URL('../../ironline/public/how-it-works.html', import.meta.url), 'utf8').catch((error) => {
    if (error.code !== 'ENOENT') throw error;
  });
  for (const [channel, fingerprint] of Object.entries(fingerprints)) {
    const filename = `${channel}.pub`;
    const pin = await readFile(new URL(`../keys/${filename}`, import.meta.url), 'utf8');
    const raw = Buffer.from(pin, 'base64');
    assert.equal(raw.length, 32);
    assert.equal(pin, `${raw.toString('base64')}\n`);
    assert.equal(createHash('sha256').update(raw).digest('hex'), fingerprint);
    assert.ok(readme.includes(fingerprint));
    assert.ok(readme.includes(`https://ironline.omegaconceptsdesign.com/downloads/${filename}`));
    if (hosted !== undefined) {
      assert.ok(hosted.includes(`href="/downloads/${filename}"`));
      assert.equal(await readFile(new URL(`../../ironline/public/downloads/${filename}`, import.meta.url), 'utf8'), pin);
    }
  }
});
