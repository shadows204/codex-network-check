import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { setTimeout } from 'node:timers/promises';

const path = fileURLToPath(new URL('../dist/server.cjs', import.meta.url));

test('local MCP exposes a passive panel and handles repeated local scans without conversation data', {skip: process.platform !== 'darwin'}, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'network-check-test-'));
  const client = new Client({ name: 'test-host', version:'1' });
  const transport = new StdioClientTransport({ command:process.execPath, args:[path],
    env:{...process.env, NETWORK_CHECK_DATA:dir}, stderr:'ignore' });
  await client.connect(transport);
  try {
    const { tools } = await client.listTools();
    const menu = tools.find(t => t.name === 'open_panel');
    assert.deepEqual(menu._meta['openai/ui'].entrypoints.map(e => e.type), ['global','thread']);
    const panel = await client.readResource({uri:menu._meta.ui.resourceUri});
    assert.match(panel.contents[0].mimeType, /profile=mcp-app/);
    assert.match(panel.contents[0].text, /开始完整检测/);
    assert.match(panel.contents[0].text, /Google、YouTube、GitHub 和 Claude/);
    const call = (name, args = {}) => client.callTool({name, arguments:args});
    await call('open_panel');
    assert.equal((await call('read_panel_state'))._meta.latest, undefined);
    for (let i=0; i<2; i++) {
      const start = (await call('start_scan',{mode:'local'}))._meta.job;
      let result;
      for (let j=0; j<50; j++) {
        result = await call('scan_status',{id:start.id});
        if (result._meta.job.stage === 'done') break;
        await setTimeout(100);
      }
      assert.equal(result._meta.job.stage, 'done');
      assert.equal(result._meta.job.report.local.platform,'darwin');
      assert.equal(result._meta.job.report.exits,undefined);
      assert.equal(result._meta.job.report.targetDns,undefined);
      assert.deepEqual(result.content,[]);
      assert.equal(result.structuredContent,undefined);
      assert.equal(Boolean(result._meta.previous), i===1);
    }
  } finally {
    await client.close();
    await rm(dir,{recursive:true,force:true});
  }
});

