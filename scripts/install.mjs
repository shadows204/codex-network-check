import { cp, mkdir, writeFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { homedir } from 'node:os';

const stage = process.env.NETWORK_CHECK_MARKETPLACE || join(homedir(), '.codex', 'local-marketplaces', 'network-check');
const plugin = join(stage, 'plugins', 'codex-network-check');
const marketDir = join(stage, '.agents', 'plugins');
await Promise.all([mkdir(plugin, { recursive: true }), mkdir(marketDir, { recursive: true })]);
for (const name of ['.codex-plugin', 'dist']) {
  await cp(new URL('../' + name, import.meta.url), join(plugin, name), { recursive: true });
}
const legacy = { mcpServers: { network_check: {
  command: process.execPath, args: [join(plugin, 'dist', 'server.cjs')],
  cwd: plugin, startup_timeout_sec: 12, tool_timeout_sec: 12
} } };
await writeFile(join(plugin, '.mcp.json'), JSON.stringify(legacy, null, 2) + '\n');
await cp(new URL('../.agents/plugins/marketplace.json', import.meta.url), join(marketDir, 'marketplace.json'));
const cli = process.env.NETWORK_CHECK_CODEX || 'codex';
for (const args of [
  ['plugin', 'marketplace', 'add', stage, '--json'],
  ['plugin', 'add', 'codex-network-check@network-check-local', '--json']
]) execFileSync(cli, args, { stdio: 'inherit', timeout: 30000 });

