import { readFile, mkdir, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { canonicalIP } from './network.mjs';

const folder = process.env.NETWORK_CHECK_DATA || join(homedir(), 'Library', 'Application Support', 'Codex Network Check');
const file = join(folder, 'policy.json');
export const defaults = { strategy: 'automatic', expectProxy: false, ipv6: 'auto', ipv6Expected: [], dnsExpected: [] };
function addresses(list, v6 = false) {
  return [...new Set((Array.isArray(list) ? list : []).slice(0, 64).map(canonicalIP)
    .filter(ip => ip && (!v6 || ip.includes(':'))))];
}
export function normalizePolicy(value) {
  return {
    strategy: value?.strategy === 'system-route' ? 'system-route' : 'automatic',
    expectProxy: value?.expectProxy === true,
    ipv6: value?.ipv6 === 'blocked' ? 'blocked' : 'auto',
    ipv6Expected: addresses(value?.ipv6Expected, true),
    dnsExpected: addresses(value?.dnsExpected)
  };
}
export async function load() {
  try {
    const data = JSON.parse(await readFile(file, 'utf8'));
    return { policy: normalizePolicy(data.policy), baseline: data.baseline ? {
      at: data.baseline.at, ipv6: addresses(data.baseline.ipv6, true), dns: addresses(data.baseline.dns)
    } : null };
  } catch (err) { if (err.code === 'ENOENT') return { policy: defaults, baseline: null }; throw err; }
}
export async function save(data) {
  await mkdir(folder, { recursive: true, mode: 0o700 });
  const staged = join(folder, 'policy.' + randomUUID() + '.tmp');
  try {
    await writeFile(staged, JSON.stringify(data, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
    await rename(staged, file);
  } finally { await rm(staged, { force: true }); }
}

