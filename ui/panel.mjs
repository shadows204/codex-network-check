import { App, applyDocumentTheme, applyHostStyleVariables } from '@modelcontextprotocol/ext-apps';
const app = new App({ name: 'Network Check', version: '0.1.2' });
const $ = id => document.getElementById(id);
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const stages = { local: '正在读取本机网络设置…', outlets: '正在探测公网出口和目标网站 DNS…', reputation: '正在查出口 IP 信誉…' };
const levels = { expected: '符合预期', unseen: '未观测到', unknown: '证据不足', different: '偏离预期', suspected: '疑似泄漏' };
let current = null, previous = null, busy = false, compare = false, downloadUrl = null;
const formatTime = time => new Date(time).toLocaleString();
const list = text => text.split(/[\s,，]+/).filter(Boolean);
const string = value => value == null || value === '' ? '—' : String(value);
const add = (parent, tag, text, cls) => {
  const el = document.createElement(tag);
  if (text != null) el.textContent = text;
  if (cls) el.className = cls;
  parent.append(el);
  return el;
};
function theme(context) {
  if (context?.theme) applyDocumentTheme(context.theme);
  if (context?.styles?.variables) applyHostStyleVariables(context.styles.variables);
}
app.onhostcontextchanged = theme;
async function call(name, args = {}) {
  const response = await app.callServerTool({ name, arguments: args });
  if (response.isError) throw new Error(response.content?.[0]?.text || '本机检测服务返回错误。');
  if (!response._meta) throw new Error('客户端没有转发面板数据，请确认本机插件版本。');
  return response._meta;
}

function redactIP(ip) {
  if (!ip) return '—';
  if (ip.includes(':')) return ip.split(':').slice(0, 2).join(':') + ':…';
  const parts = ip.split('.');
  return parts.length === 4 ? parts.slice(0, 3).join('.') + '.×' : '已遮蔽';
}
const viewIP = ip => $('reveal').checked ? string(ip) : redactIP(ip);
const reveal = value => $('reveal').checked ? string(value) : value ? '已遮蔽' : '—';
const routeText = route => route ? route.interface + (route.gateway ? ' · ' + reveal(route.gateway) : '') : '未读取到路由';
const delta = (oldList, newList) => {
  const removed = oldList.filter(x => !newList.includes(x)), added = newList.filter(x => !oldList.includes(x));
  if (!removed.length && !added.length) return '一致';
  return [removed.length ? '上次 ' + removed.map(viewIP).join('、') : '', added.length ? '本次 ' + added.map(viewIP).join('、') : ''].filter(Boolean).join(' → ');
};
function table(parent, headers, data, caption) {
  const container = add(parent, 'div', null, 'table-wrap');
  const t = add(container, 'table');
  if (caption) add(t, 'caption', caption);
  const head = add(add(t, 'thead'), 'tr');
  for (const title of headers) { const th = add(head, 'th', title); th.scope = 'col'; }
  const body = add(t, 'tbody');
  for (const cells of data) {
    const row = add(body, 'tr');
    for (const value of cells) add(row, 'td', string(value));
  }
}
function card(parent, title) {
  const section = add(parent, 'section', null, 'card');
  add(section, 'h2', title);
  return section;
}
function details(parent, title) {
  const section = add(parent, 'details', null, 'card');
  add(section, 'summary', title);
  return section;
}
function renderSummary(report) {
  const parent = $('summary'); parent.replaceChildren();
  const tile = (title, value) => {
    const el = add(parent, 'div', null, 'tile');
    add(el, 'div', title, 'muted'); add(el, 'strong', value);
  };
  const ips = family => report.exits?.find(x => x.family === family)?.ips || [];
  if (report.mode === 'full') {
    tile('IPv4 公网出口', ips(4).map(viewIP).join('、') || '未观测到');
    tile('IPv6 公网出口', ips(6).map(viewIP).join('、') || '未观测到');
    tile('目标网站 DNS', report.targetDns ? (report.targetDns.level === 'expected' ? '正常（本机）' : '证据不足') : '未执行');
    tile('IPv6 泄漏判定', levels[report.assessment?.ipv6?.level] || '未执行');
  } else {
    tile('IPv4 路由', report.local.routes.sample4?.interface || '未读取到');
    tile('IPv6 路由', report.local.routes.sample6?.interface || '未读取到');
    tile('DNS 配置', report.local.dns ? report.local.dns.length + ' 组' : '读取失败');
  }
}
function renderTargetDns(out, r) {
  const result = r.targetDns;
  if (!result) return;
  const dns = card(out, '目标网站 DNS');
  const line = add(dns, 'p');
  const passed = result.sites.filter(site => site.level === 'expected').length;
  add(line, 'span', result.level === 'expected' ? '正常（本机）' : '证据不足', 'badge ' + result.level);
  add(line, 'span', `${passed} / ${result.sites.length} 个站点观测到本机隧道接管`);
  if (r.networkChanged) add(dns, 'p', '检测期间网络设置变化，请复测。');
  const types = { 'fake-ip': 'Fake-IP', public: '公网', other: '非公网' };
  const siteStatus = { expected: '隧道接管', unknown: '证据不足', unseen: '无解析结果' };
  table(dns, ['网站', '系统解析地址与路由', '判定'], result.sites.map(site => [
    `${site.name} · ${site.hostname}`,
    site.answers.map(answer => `IPv${answer.family} ${viewIP(answer.ip)}（${types[answer.kind]} · ${answer.route?.interface || '无可用路由信息'}）`).join('、'),
    site.error ? '查询失败（' + site.error + '）' : siteStatus[site.level]
  ]));
  add(dns, 'p', '「正常（本机）」表示四站的系统解析均返回指向隧道的 Fake-IP。上游解析器和浏览器安全 DNS 需要独立验证。', 'muted note');
}
function renderExternal(out, r) {
  if (!r.exits) return;
  const egress = card(out, '公网出口');
  add(egress, 'p', r.path.kind === 'proxy'
    ? 'HTTPS 请求经过本机显式代理。地址族根据目标服务和回显地址识别。'
    : 'HTTPS 请求按系统路由／TUN，分别使用 IPv4 和 IPv6。', 'muted');
  table(egress, ['探测地址族', '来源', '实际出口或失败原因', 'HTTPS 耗时'],
    r.exits.flatMap(x => x.samples.map(sample => ['IPv' + x.family, sample.service,
      sample.ip ? viewIP(sample.ip) + (sample.family !== x.family ? '（实际 IPv' + sample.family + '）' : '') : sample.error, sample.ms == null ? '—' : sample.ms + ' ms'])));
  if (r.exits.some(x => x.ips.length > 1)) add(egress, 'p', '同一地址族在不同探测点看到不同出口。结果可能受分流或出口轮换影响。', 'muted');

  const verdicts = card(out, '泄漏判定');
  for (const [key, title] of [['dns','DNS 外部观测'],['ipv6','IPv6']]) {
    const value = r.assessment[key], line = add(verdicts, 'p');
    add(line, 'span', title + ' · ' + levels[value.level], 'badge ' + value.level);
    add(line, 'span', value.text);
  }
  if (r.networkChanged) add(verdicts, 'p', '检测前后网络设置发生变化，请复测。');
  const dns = card(out, '外部观测到的 DNS 解析器');
  const d = r.observedDns;
  add(dns, 'p', d.queryStatus + (d.queryMs == null ? '' : ' · 本机查询耗时 ' + d.queryMs + ' ms'), 'muted');
  if (d.error) add(dns, 'p', d.error);
  if (d.resolvers.length) {
    table(dns, ['解析器公网地址', '地址族', '到权威 DNS 的协议'],
      d.resolvers.map(y => [viewIP(y.ip), 'IPv' + y.family, y.upstreamTransport]));
    add(dns, 'p', '此处协议指递归解析器到测试服务器的连接。本机到递归解析器的加密、浏览器安全 DNS 和分流域名需要单独验证。', 'muted note');
  }
  const rep = card(out, '出口地区与信誉');
  if (!r.reputation.length) add(rep, 'p', '目前没有可用于查分的公网出口。');
  for (const result of r.reputation) {
    add(rep, 'h3', viewIP(result.ip));
    const geo = result.readings.filter(y => y.region || y.asn || y.provider);
    for (const y of geo) add(rep, 'p',
      [y.name, y.region, y.asn, y.provider].filter(Boolean).join(' · '), 'muted note');
    table(rep, ['来源', '分数', '平台标签或状态'], result.readings.map(y => {
      const tags = [['datacenter','机房'],['proxy','代理'],['vpn','VPN'],['tor','Tor'],['abuse','滥用记录']]
        .filter(([key]) => y[key]).map(([, value]) => value);
      return [y.name, y.score == null ? '—' : y.score + (y.direction === 'reputation' ? ' ↑' : ' ↓'),
        [y.error, y.grade, y.lowCoverage ? '数据覆盖不足' : null, ...tags].filter(Boolean).join(' · ')];
    }), (result.cached ? '缓存 · ' : '') + formatTime(result.at));
  }
}
function renderLocal(out, r) {
  const local = r.local;
  const links = details(out, '本机接口、路由与代理');
  add(links, 'p', '执行环境 · macOS ' + local.architecture + ' · Darwin ' + local.kernel);
  table(links, ['路由', '出接口及网关'], [
    ['IPv4 默认', routeText(local.routes.ipv4)], ['IPv6 默认', routeText(local.routes.ipv6)],
    ['IPv4 参考地址', routeText(local.routes.sample4)], ['IPv6 参考地址', routeText(local.routes.sample6)]
  ]);
  table(links, ['接口', '类型', '本机地址'], local.interfaces.map(x => [
    x.name, x.tunnel ? '隧道型' : '网络接口', x.addresses.map(y => y.family + ' ' + viewIP(y.ip)).join(' · ')
  ]));
  if (local.proxy) {
    add(links, 'p', 'PAC／自动代理 ' + (local.proxy.pac ? '已启用' : '未启用') +
      (local.proxy.scoped ? ' · 存在接口专用配置' : ''));
    if (local.proxy.endpoints.length) table(links, ['系统代理', '地址', '端口'],
      local.proxy.endpoints.map(y => [y.kind, reveal(y.host), y.port]));
  } else add(links, 'p', '无法读取系统代理设置。');
  const dns = details(out, '系统 DNS 配置');
  if (local.dns?.length) table(dns, ['组', '域或搜索后缀', '接口', '配置的 DNS', '范围'],
    local.dns.map(x => [x.number, reveal([x.domain, ...x.search].filter(Boolean).join('、')),
      x.scope, x.servers.map(viewIP).join('、'), x.flags]));
  else add(dns, 'p', '没有可显示的系统 DNS 记录。');
  add(dns, 'p', '系统 DNS 配置可能指向本机或路由器，再转发到其他解析器。', 'muted note');
}
function compareReports(report, prior) {
  const container = $('comparison');
  container.replaceChildren();
  container.hidden = !compare;
  if (!compare || !prior) return;
  add(container, 'h2', '与 ' + formatTime(prior.finished) + ' 对比');
  const items = add(container, 'ul', null, 'diff');
  for (const f of [4,6]) {
    const ipSet = r => r.exits?.find(x => x.family === f)?.ips ?? [];
    if (report.exits && prior.exits) add(items, 'li', 'IPv' + f + ' 公网出口 · ' + delta(ipSet(prior), ipSet(report)));
    const key = 'sample' + f;
    const from = prior.local.routes[key]?.interface ?? '—', to = report.local.routes[key]?.interface ?? '—';
    add(items, 'li', 'IPv' + f + ' 出接口 · ' + (from === to ? '一致（' + to + '）' : from + ' → ' + to));
  }
  const resolvers = r => r.observedDns?.resolvers?.map(x => x.ip) ?? [];
  if (report.observedDns && prior.observedDns) add(items, 'li', 'DNS 外部解析器 · ' + delta(resolvers(prior), resolvers(report)));
  const configured = r => [...new Set(r.local.dns?.flatMap(x => x.servers) ?? [])];
  add(items, 'li', '系统配置的 DNS · ' + delta(configured(prior), configured(report)));
  add(items, 'li', '系统代理配置 · ' + (JSON.stringify(prior.local.proxy) === JSON.stringify(report.local.proxy) ? '一致' : '已变化'));
}
function render() {
  const r = current?.report;
  if (!r) return;
  $('results').hidden = false;
  renderSummary(r);
  $('compare').disabled = !previous;
  $('compare').textContent = compare ? '关闭对比' : '对比上次';
  compareReports(r, previous);
  const out = $('output'); out.replaceChildren();
  if (r.path?.reason) add(card(out, '完整检测待确认'), 'p', r.path.reason);
  renderTargetDns(out, r);
  renderExternal(out, r);
  renderLocal(out, r);
  $('baselineControls').hidden = r.path?.kind !== 'route' || r.networkChanged || !r.exits?.some(x => x.ips.length);
  if (!$('exportPanel').hidden) setExport();
}
function setExport() {
  const input = current?.report;
  if (!input) return;
  function mask(value, parentKey) {
    if ($('reveal').checked) return value;
    if (Array.isArray(value)) return value.map(x => mask(x, parentKey));
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, mask(item, key)]));
    if (typeof value === 'string' && ['ip','ips','servers','gateway','host','domain','search'].includes(parentKey))
      return ['ip','ips','servers'].includes(parentKey) ? redactIP(value) : '已遮蔽';
    return value;
  }
  const data = JSON.stringify(mask(input), null, 2);
  $('json').value = data;
  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  downloadUrl = URL.createObjectURL(new Blob([data], { type: 'application/json' }));
  $('download').href = downloadUrl;
}
function controls(state) {
  busy = state;
  for (const id of ['local','full','save']) $(id).disabled = state;
}
async function follow(job) {
  controls(true);
  try {
    while (job.stage !== 'done' && job.stage !== 'error') {
      $('status').textContent = stages[job.stage] || '检测中…';
      await delay(600);
      const result = await call('scan_status', { id: job.id });
      job = result.job;
      previous = result.previous;
    }
    if (job.stage === 'error') throw new Error(job.error);
    current = job; compare = false;
    $('confirmDirect').checked = false;
    $('baseline').disabled = true;
    $('exportPanel').hidden = true;
    $('status').textContent = (job.report.path?.kind === 'blocked' ? '本机检查完成，联网检测待确认 · ' : '检测完成 · ') + formatTime(job.report.finished);
    render();
  } finally { controls(false); }
}
async function start(mode) {
  if (busy) return;
  controls(true);
  $('status').textContent = '正在启动…';
  try { await follow((await call('start_scan', { mode })).job); }
  catch (err) { $('status').textContent = err.message; controls(false); }
}
function baselineText(at) {
  $('baselineStatus').textContent = at ? '已保存直连基准 · ' + formatTime(at) : '';
}
function setPolicy(policy) {
  $('strategy').value = policy.strategy;
  $('expectProxy').checked = policy.expectProxy;
  $('blockIPv6').checked = policy.ipv6 === 'blocked';
  $('ipv6Expected').value = policy.ipv6Expected.join('\n');
  $('dnsExpected').value = policy.dnsExpected.join('\n');
}
$('local').onclick = () => start('local');
$('full').onclick = () => start('full');
$('reveal').onchange = render;
$('compare').onclick = () => { compare = !compare; render(); };
$('export').onclick = () => { $('exportPanel').hidden = false; $('exportPanel').open = true; setExport(); };
$('confirmDirect').onchange = () => { $('baseline').disabled = !$('confirmDirect').checked; };
$('baseline').onclick = async () => {
  $('baseline').disabled = true;
  try { baselineText((await call('set_baseline', { id: current.id, confirmedDirect: true })).baselineAt); $('confirmDirect').checked = false; }
  catch (error) { $('baselineStatus').textContent = error.message; $('baseline').disabled = false; }
};
$('settings').onsubmit = async event => {
  event.preventDefault(); $('save').disabled = true;
  try {
    const result = await call('save_policy', { strategy: $('strategy').value, expectProxy: $('expectProxy').checked,
      ipv6: $('blockIPv6').checked ? 'blocked' : 'auto', ipv6Expected: list($('ipv6Expected').value), dnsExpected: list($('dnsExpected').value) });
    setPolicy(result.policy);
    $('policyStatus').textContent = '已保存。下次检测会使用新设置。';
  } catch (error) { $('policyStatus').textContent = error.message; }
  finally { $('save').disabled = busy; }
};
app.connect().then(async () => {
  theme(app.getHostContext());
  const data = await call('read_panel_state');
  setPolicy(data.policy);
  baselineText(data.baselineAt);
  if (data.latest) {
    current = data.latest;
    previous = (await call('scan_status', { id: current.id })).previous;
    $('status').textContent = '最近一次检测 · ' + formatTime(current.report.finished);
    render();
  } else $('status').textContent = '准备就绪';
  if (data.active) await follow(data.active); else controls(false);
}).catch(error => { $('status').textContent = error.message || '本机检测服务未连接。'; });

