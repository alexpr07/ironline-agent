import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { lstat, mkdir, readFile, realpath, rmdir, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { assertStableProtection } from './publish-channel.mjs';

const owner = 'alexpr07';
const repo = `${owner}/ironline-agent`;
const repoFlag = `github.com/${repo}`;
const endpoint = `repos/${repo}`;
const channels = { beta: 'beta', stable: 'main' };
const repoVariables = ['BETA_PUBLIC_KEY', 'STABLE_PUBLIC_KEY', 'STABLE_POLICY_REVIEWED', 'RELEASE_PUBLIC_KEY'];
const secrets = ['RELEASE_SIGNING_KEY'];
const requireThat = (condition, message) => { if (!condition) throw new Error(message); };

function runGh(args, input) {
  const result = spawnSync('gh', args, {
    input, encoding: 'utf8', windowsHide: true, timeout: 30000,
    env: { ...process.env, GH_PROMPT_DISABLED: '1', GH_DEBUG: '', GH_FORCE_TTY: '' },
    maxBuffer: 1024 * 1024
  });
  if (result.error?.code === 'ENOENT') throw new Error('Install and authenticate GitHub CLI before checking or provisioning channels');
  requireThat(result.status === 0, `GitHub CLI ${args[0]} command failed; check access and the repository settings`);
  return result.stdout;
}

const stat = (path) => lstat(path).catch((error) => { if (error.code !== 'ENOENT') throw error; });

const windowsDiskCheck = `
$ErrorActionPreference = 'Stop'
$p = $env:IRONLINE_PRIVATE_KEY_DIRECTORY
$volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($p))
if ($volume.DriveType -ne [IO.DriveType]::Fixed -or $volume.DriveFormat -ne 'NTFS') { throw 'Expected local NTFS' }
$parent = [IO.DirectoryInfo]::new($p).Parent
while ($null -ne $parent) {
  $item = Get-Item -LiteralPath $parent.FullName -Force
  if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Untrusted parent' }
  $parent = $parent.Parent
}
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
`;

function windowsCommand(name, args, path) {
  const systemRoot = process.env.SystemRoot;
  requireThat(/^[A-Za-z]:\\[^\\]/.test(systemRoot || ''), 'Windows SystemRoot must be a local absolute path');
  try {
    return execFileSync(join(systemRoot, 'System32', name), args, {
      encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], timeout: 15000,
      env: { ...process.env, IRONLINE_PRIVATE_KEY_DIRECTORY: path }
    }).trim();
  } catch {
    throw new Error('Could not establish a private Windows directory on local NTFS');
  }
}

const powershell = (script, path) => windowsCommand('WindowsPowerShell\\v1.0\\powershell.exe',
  ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], path);

async function lockWindowsDirectory(path) {
  const sid = powershell(`${windowsDiskCheck}\n$sid`, path);
  requireThat(/^S-\d+(?:-\d+)+$/.test(sid), 'Could not identify the current Windows user');
  await mkdir(path, { recursive: false });
  const created = await lstat(path, { bigint: true });
  try {
    windowsCommand('icacls.exe', [path, '/inheritance:r', '/grant:r', `*${sid}:(OI)(CI)F`], path);
    const verified = powershell(`${windowsDiskCheck}
$item = Get-Item -LiteralPath $p -Force
if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Untrusted directory' }
$acl = Get-Acl -LiteralPath $p
$sidType = [Security.Principal.SecurityIdentifier]
$rules = @($acl.GetAccessRules($true, $true, $sidType))
if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner($sidType).Value -ne $sid -or $rules.Count -ne 1) { throw 'Unexpected directory ACL' }
$rule = $rules[0]
$full = [Security.AccessControl.FileSystemRights]::FullControl
$inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
if ($rule.IsInherited -or $rule.IdentityReference.Value -ne $sid -or $rule.AccessControlType -ne 'Allow' -or
    ($rule.FileSystemRights -band $full) -ne $full -or $rule.InheritanceFlags -ne $inherit -or $rule.PropagationFlags -ne 'None') {
  throw 'Unexpected access rule'
}
'verified'`, path);
    const current = await lstat(path, { bigint: true });
    requireThat(verified === 'verified' && current.isDirectory() && !current.isSymbolicLink() &&
      current.dev === created.dev && current.ino === created.ino, 'Windows directory privacy could not be verified');
  } catch (error) {
    const current = await lstat(path, { bigint: true }).catch(() => null);
    if (current?.isDirectory() && !current.isSymbolicLink() && current.dev === created.dev && current.ino === created.ino) {
      await rmdir(path).catch(() => {});
    }
    throw error;
  }
}

export async function privateDirectory(input) {
  requireThat(typeof input === 'string' && isAbsolute(input), 'Use an absolute private directory');
  const path = resolve(input);
  if (process.platform === 'win32') {
    const home = resolve(homedir());
    requireThat(/^[A-Za-z]:[/\\]/.test(input) && dirname(path).toLowerCase() === home.toLowerCase() &&
      /^ironline-keys-[A-Za-z0-9_-]+$/.test(basename(path)) && !await stat(path),
    'Use a new local folder named ironline-keys-NAME directly under your Windows home directory');
    requireThat((await realpath(home)).toLowerCase() === home.toLowerCase(), 'Windows home must not be a symlink or junction');
    for (let parent = home; ; parent = dirname(parent)) {
      requireThat((await lstat(parent)).isDirectory() && !await stat(join(parent, '.git')),
        'Store channel keys outside Git repositories and worktrees');
      if (dirname(parent) === parent) break;
    }
    await lockWindowsDirectory(path);
    return path;
  }
  const uid = process.getuid();
  requireThat(await realpath(path) === path, 'Use the real private directory path, not a symlink');
  const start = await stat(path);
  requireThat(start?.isDirectory() && start.uid === uid && (start.mode & 0o777) === 0o700, 'Private directory must be owned by you with mode 0700');
  for (let parent = path; ; parent = dirname(parent)) {
    const state = await lstat(parent);
    requireThat(state.isDirectory() && (state.uid === uid || state.uid === 0) &&
      (!(state.mode & 0o022) || (state.mode & 0o1000)), 'Private directory has an untrusted parent');
    requireThat(!await stat(join(parent, '.git')), 'Store channel keys outside Git repositories and worktrees');
    if (dirname(parent) === parent) break;
  }
  return path;
}

export async function configureChannels({ apply = false, reviewer, directory, allowSelfReview = false } = {},
  { gh = runGh, inspectDirectory = privateDirectory } = {}) {
  requireThat(!apply || typeof reviewer === 'string' && /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/.test(reviewer), 'Enter a GitHub reviewer login');
  requireThat(!allowSelfReview || apply && reviewer.toLowerCase() === owner, 'Only the repository owner can request the self-review exception');
  const view = JSON.parse(gh(['repo', 'view', '--json', 'nameWithOwner,url']));
  requireThat(view.nameWithOwner === repo && view.url === `https://github.com/${repo}`, `Run from the ${repo} checkout on github.com`);

  const api = (path, method = 'GET', data) => gh(['api', '--hostname', 'github.com', '--method', method, path,
    ...(data === undefined ? [] : ['--input', '-'])], data === undefined ? undefined : JSON.stringify(data));
  const page = (path, name) => {
    const raw = gh(['api', '--hostname', 'github.com', '--paginate', '--slurp', `${path}?per_page=100`]);
    const pages = JSON.parse(raw);
    requireThat(Array.isArray(pages) && pages.length > 0 && pages.every((p) => Array.isArray(p[name])), 'Unexpected GitHub list response');
    return pages.flatMap((p) => p[name]);
  };
  const names = (kind, key) => page(`${endpoint}/${kind}`, key).map(({ name }) => name);
  const existing = names('environments', 'environments');
  const existingVars = names('actions/variables', 'variables');
  const existingSecrets = names('actions/secrets', 'secrets');
  requireThat(!existing.some((name) => Object.hasOwn(channels, name)) &&
    !existingVars.some((name) => repoVariables.includes(name.toUpperCase())) &&
    !existingSecrets.some((name) => secrets.includes(name.toUpperCase())),
  'Existing release environments or keys found; no changes made. Use the partial provisioning instructions.');
  if (!apply) return { checked: true };

  const person = JSON.parse(api(`users/${reviewer}`));
  requireThat(person.type === 'User' && typeof person.login === 'string' && person.login.toLowerCase() === reviewer.toLowerCase() &&
    Number.isSafeInteger(person.id) && person.id > 0, 'Invalid GitHub reviewer');
  if (allowSelfReview) requireThat(JSON.parse(api('user')).login === owner, 'Only the authenticated repository owner can allow self-review');

  const destination = await inspectDirectory(directory);
  const files = Object.keys(channels).map((channel) => ({
    channel, der: join(destination, `${channel}.pkcs8.der`), pub: join(destination, `${channel}.pub`)
  }));
  for (const { der, pub } of files) {
    requireThat(!await stat(der) && !await stat(pub), 'Release key files already exist; no files overwritten');
  }
  const variable = (name, value, channel) =>
    gh(['variable', 'set', name, '--repo', repoFlag, ...(channel ? ['--env', channel] : []), '--body', value]);
  const fingerprints = {};
  try {
    for (const output of files) {
      const { channel, der, pub } = output;
      const keys = generateKeyPairSync('ed25519');
      const bytes = keys.privateKey.export({ format: 'der', type: 'pkcs8' });
      const raw = keys.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
      try { await writeFile(der, bytes, { flag: 'wx', mode: 0o600 }); }
      finally { bytes.fill(0); }
      output.publicKey = raw.toString('base64');
      await writeFile(pub, `${output.publicKey}\n`, { flag: 'wx', mode: 0o600 });
      fingerprints[channel] = createHash('sha256').update(raw).digest('hex');
    }
    for (const { channel, publicKey, der } of files) {
      const environment = `${endpoint}/environments/${channel}`;
      requireThat(!names('environments', 'environments').includes(channel), 'Environment appeared during setup; no existing environment overwritten');
      api(environment, 'PUT', {
        can_admins_bypass: false, deployment_branch_policy: { protected_branches: false, custom_branch_policies: true },
        ...(channel === 'stable' ? { reviewers: [{ type: 'User', id: person.id }], prevent_self_review: !allowSelfReview } : {})
      });
      api(`${environment}/deployment-branch-policies`, 'POST', { name: channels[channel], type: 'branch' });
      const policies = page(`${environment}/deployment-branch-policies`, 'branch_policies');
      requireThat(policies.length === 1 && policies[0].type === 'branch' && policies[0].name === channels[channel],
        'Unexpected deployment branch policies');
      if (channel === 'stable') {
        const saved = JSON.parse(api(environment));
        assertStableProtection(saved, 'true');
        requireThat(saved.protection_rules.some((rule) => rule.type === 'required_reviewers' &&
          (allowSelfReview ? rule.prevent_self_review !== true : rule.prevent_self_review === true) && rule.reviewers?.some((entry) =>
            entry.type === 'User' && entry.reviewer?.id === person.id)), 'Stable reviewer configuration was not confirmed');
      }
      const privateBytes = await readFile(der);
      const encoded = Buffer.from(privateBytes.toString('base64'));
      try { gh(['secret', 'set', 'RELEASE_SIGNING_KEY', '--repo', repoFlag, '--env', channel], encoded); }
      finally { privateBytes.fill(0); encoded.fill(0); }
      variable('RELEASE_PUBLIC_KEY', publicKey, channel);
      variable(`${channel.toUpperCase()}_PUBLIC_KEY`, publicKey);
    }
    variable('STABLE_POLICY_REVIEWED', 'true');
  } catch (error) {
    throw new Error(`Provisioning may be partial: ${error.message}. Keep your private files and follow the README recovery steps.`);
  }
  return { fingerprints };
}

async function main(args) {
  const apply = args[0] === '--apply';
  const allowSelfReview = args[3] === '--allow-self-review';
  requireThat(apply ? args.length === 3 || args.length === 4 && allowSelfReview : !args.length || args.length === 1 && args[0] === '--check',
    'Usage: configure-channels.mjs [--check | --apply REVIEWER /absolute/private/directory [--allow-self-review]]');
  const result = await configureChannels({ apply, reviewer: args[1], directory: args[2], allowSelfReview });
  if (result.checked) console.log('No release configuration found; read-only check complete.');
  else for (const [channel, digest] of Object.entries(result.fingerprints)) console.log(`${channel} public key SHA-256: ${digest}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error.code ? `Setup filesystem operation failed (${error.code})` : error.message);
    process.exitCode = 1;
  });
}
