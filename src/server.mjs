import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { registerAppResource, registerAppTool, RESOURCE_MIME_TYPE } from '@modelcontextprotocol/ext-apps/server';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { canonicalIP, scan } from './network.mjs';
import { load, save, normalizePolicy } from './storage.mjs';

const server = new McpServer({ name: 'network-check', version: '0.1.2' });
const panel = 'ui://network-check/panel.html';
const readOnly = { readOnlyHint: true, destructiveHint: false };
const appOnly = { ui: { visibility: ['app'] } };
const result = fields => ({ content: [], _meta: fields });
const failure = text => ({ isError: true, content: [{ type: 'text', text }] });
const modeSchema = z.enum(['local', 'full']);
const empty = z.object({}).strict();
registerAppResource(server, 'Network Check', panel, {}, async () => ({
  contents: [{
    uri: panel, mimeType: RESOURCE_MIME_TYPE,
    text: await readFile(join(__dirname, 'panel.html'), 'utf8'),
    _meta: { ui: { prefersBorder: false }, 'openai/ui': {
      preferredDisplayMode: 'fullscreen', availableDisplayModes: ['fullscreen', 'inline']
    } }
  }]
}));
registerAppTool(server, 'open_panel', {
  title: 'Network Check', description: '打开本机网络检测面板。等待用户点击才执行检测。',
  inputSchema: empty, annotations: readOnly,
  _meta: {
    ui: { resourceUri: panel, visibility: ['model', 'app'] },
    'openai/ui': { entrypoints: [{ type: 'global' }, { type: 'thread' }] }
  }
}, async () => ({ content: [{ type: 'text', text: 'Network Check 面板已打开。' }] }));

function tool(name, title, description, inputSchema, handler, read = true) {
  registerAppTool(server, name, {
    title, description, inputSchema, _meta: appOnly,
    annotations: { readOnlyHint: read, destructiveHint: false }
  }, handler);
}

const jobs = new Map();
const latest = new Map();
const previous = new Map();
let active = null;
const snapshot = job => ({ id: job.id, stage: job.stage, mode: job.mode, error: job.error, report: job.report });
const state = load();
state.catch(() => {});
tool('read_panel_state', '读取面板状态', '读取本机策略及本次运行中的检测记录。不会发起网络请求。', empty, async () => {
  const { policy, baseline } = await state;
  const last = [...latest.values()].sort((a,b) => b.report.finished - a.report.finished)[0];
  return result({ policy, baselineAt: baseline?.at, latest: last && snapshot(last),
    active: active && snapshot(active) });
});
tool('start_scan', '开始本机网络检测', '完整检测会查询目标网站的 DNS，并连接公网 IP 回显、DNS 观测及信誉服务。',
  z.object({ mode: modeSchema }).strict(), async ({ mode }) => {
    if (active) return result({ job: snapshot(active) });
    if (jobs.size >= 8) jobs.delete(jobs.keys().next().value);
    const job = { id: randomUUID(), stage: 'local', mode };
    jobs.set(job.id, job);
    active = job;
    void (async () => {
      try {
        const { policy, baseline } = await state;
        job.report = await scan({ mode, strategy: policy.strategy, policy, baseline,
          progress(stage) { job.stage = stage; } });
        job.stage = 'done';
        const last = latest.get(mode);
        if (last) previous.set(mode, last);
        latest.set(mode, job);
      } catch {
        job.stage = 'error';
        job.error = '检测未完成。请确认本机系统为 macOS，且本机配置可读。';
      } finally { active = null; }
    })();
    return result({ job: snapshot(job) });
  }
);
tool('scan_status', '查看检测进度', '读取指定检测的进度和结果。', z.object({ id: z.string().uuid() }).strict(), async ({ id }) => {
  const job = jobs.get(id);
  if (!job) return failure('该检测记录已过期，请重新检测。');
  return result({ job: snapshot(job), previous: previous.get(job.mode)?.report });
});

const policySchema = z.object({
  strategy: z.enum(['automatic', 'system-route']), expectProxy: z.boolean(),
  ipv6: z.enum(['auto', 'blocked']),
  ipv6Expected: z.array(z.string().max(64)).max(32),
  dnsExpected: z.array(z.string().max(64)).max(64)
}).strict();
let saves = Promise.resolve();
function update(change) {
  const pending = saves.then(async () => {
    const data = await state;
    const next = change(data);
    await save(next);
    Object.assign(data, next);
    return result({ policy: data.policy, baselineAt: data.baseline?.at });
  });
  saves = pending.catch(() => {});
  return pending;
}
tool('save_policy', '保存检测设置', '仅写入插件自己的泄漏判定设置。', policySchema, async args => {
  if (args.dnsExpected.some(x => !canonicalIP(x)) || args.ipv6Expected.some(x => !canonicalIP(x)?.includes(':')))
    return failure('请输入有效的解析器 IP 和 IPv6 地址。');
  return update(data => ({ ...data, policy: normalizePolicy(args) }));
}, false);
tool('set_baseline', '保存直连基准', '将用户确认的直连检测结果中的 IPv6 和解析器保存为基准。',
  z.object({ id: z.string().uuid(), confirmedDirect: z.literal(true) }).strict(), ({ id }) => {
    const report = jobs.get(id)?.report;
    if (!report?.exits?.some(x => x.ips.length) || report.path?.kind !== 'route' || report.networkChanged)
      return failure('直连基准需要一份稳定、已获得公网地址的系统路由检测。');
    const baseline = { at: report.finished, ipv6: report.exits.find(x => x.family === 6)?.ips ?? [],
      dns: report.observedDns.resolvers.map(x => x.ip) };
    return update(data => ({ ...data, baseline }));
  }, false);

server.connect(new StdioServerTransport()).catch(() => { process.exitCode = 1; });

