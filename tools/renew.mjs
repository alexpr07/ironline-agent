import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const repo = 'alexpr07/ironline-agent';
const workflow = 'channels.yml';
const arches = ['amd64', 'arm64'];
const channels = { beta: 'beta', stable: 'main' };
const active = ['waiting', 'pending', 'requested', 'queued', 'in_progress'];
const version = /^(0|[1-9]\d{0,8})(\.(0|[1-9]\d{0,8})){2}$/;
const tree = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const hash = /^[a-f0-9]{64}$/;
const check = (match, value) => typeof value === 'string' && !/\s/.test(value) && match.test(value);

function ghCommand(args) {
  return execFileSync('gh', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 30_000 });
}

async function readManifest(commit, channel, arch, fetcher) {
  const response = await fetcher(`https://raw.githubusercontent.com/${repo}/${commit}/releases/${channel}/${arch}/manifest.json`,
    { redirect: 'error', signal: AbortSignal.timeout(15_000) });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`Unable to read ${arch} manifest (HTTP ${response.status})`);
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    if (length > 4096) throw new Error(`Oversized ${arch} manifest`);
    chunks.push(chunk);
  }
  const m = JSON.parse(Buffer.concat(chunks));
  if (!(m?.channel === channel && m.arch === arch && check(version, m.version) &&
    check(tree, m.sourceTree) && check(hash, m.sha256) && Number.isSafeInteger(m.expires) && m.expires > 0)) {
    throw new Error(`Invalid ${arch} manifest`);
  }
  return m;
}

export async function renew({ gh = ghCommand, fetcher = fetch, now = Math.floor(Date.now() / 1000) } = {}) {
  const commit = JSON.parse(gh(['api', `repos/${repo}/git/ref/heads/release-feed`])).object?.sha;
  if (!check(tree, commit)) throw new Error('Invalid release-feed commit');
  const outcomes = {};
  for (const [channel, branch] of Object.entries(channels)) {
    try {
      const [a, b] = await Promise.all(arches.map((arch) => readManifest(commit, channel, arch, fetcher)));
      if (!a && !b) { outcomes[channel] = 'not published'; continue; }
      if (!a || !b || a.version !== b.version || a.expires !== b.expires || a.sourceTree !== b.sourceTree) {
        throw new Error('Mismatched architecture manifests');
      }
      if (a.expires - now > 72 * 3600) { outcomes[channel] = 'not due'; continue; }
      const pending = active.some((status) => {
        const { total_count } = JSON.parse(gh(['api', '--method', 'GET', `repos/${repo}/actions/workflows/${workflow}/runs`,
          '-f', `branch=${branch}`, '-f', `status=${status}`, '-f', 'per_page=1']));
        if (!Number.isSafeInteger(total_count) || total_count < 0) throw new Error('Invalid workflow run listing');
        return total_count > 0;
      });
      if (pending) { outcomes[channel] = 'refresh or publication already active'; continue; }
      gh(['workflow', 'run', workflow, '--repo', repo, '--ref', branch]);
      outcomes[channel] = 'refresh requested';
    } catch (error) {
      outcomes[channel] = error;
    }
  }
  return outcomes;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    for (const [channel, outcome] of Object.entries(await renew())) {
      if (outcome instanceof Error) {
        console.error(`${channel}: ${outcome.message}`);
        process.exitCode = 1;
      } else console.log(`${channel}: ${outcome}`);
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
