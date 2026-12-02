import { execFile as run } from 'node:child_process';
import { promisify } from 'node:util';
import { arch, networkInterfaces, platform, release } from 'node:os';
import { BlockList, isIP } from 'node:net';
import { randomBytes } from 'node:crypto';

const execFile = promisify(run);
const CURL = '/usr/bin/curl';
const tunnelInterface = /^(utun|tun|ppp|ipsec|tap)/i;
const targetSites = [
  ['Google', 'www.google.com'], ['YouTube', 'www.youtube.com'],
  ['GitHub', 'github.com'], ['Claude', 'claude.ai']
];
const fakeIPs = new BlockList();
fakeIPs.addSubnet('198.18.0.0', 15, 'ipv4');
fakeIPs.addSubnet('fdfe:dcba:9876::', 64, 'ipv6');
const deny4 = new BlockList();
const deny6 = new BlockList();
for (const [net, bits] of [
  ['0.0.0.0',8], ['10.0.0.0',8], ['100.64.0.0',10], ['127.0.0.0',8],
  ['169.254.0.0',16], ['172.16.0.0',12], ['192.0.0.0',24], ['192.0.2.0',24],
  ['192.168.0.0',16], ['198.18.0.0',15], ['198.51.100.0',24], ['203.0.113.0',24], ['224.0.0.0',3]
]) deny4.addSubnet(net, bits, 'ipv4');
for (const [net, bits] of [
  ['::',96], ['::ffff:0:0',96], ['fc00::',7], ['fe80::',10], ['ff00::',8], ['2001:db8::',32]
]) deny6.addSubnet(net, bits, 'ipv6');

export function canonicalIP(value) {
  if (typeof value !== 'string') return null;
  const ip = value.trim();
  if (isIP(ip) === 4) return ip;
  if (isIP(ip) !== 6 || ip.includes('%')) return null;
  return new URL('http://[' + ip + ']').hostname.slice(1, -1);
}

export function publicIP(value) {
  const ip = canonicalIP(value);
  if (!ip) return null;
  const ipv6 = isIP(ip) === 6;
  return (ipv6 ? deny6.check(ip, 'ipv6') : deny4.check(ip, 'ipv4')) ? null : ip;
}

export function parseDns(text) {
  return [...text.matchAll(/^resolver #(\d+)\s*\n([\s\S]*?)(?=^resolver #|^DNS configuration|(?![\s\S]))/gm)].map(([, number, block]) => ({
    number: Number(number),
    servers: [...block.matchAll(/^\s*nameserver\[\d+\]\s*:\s*(\S+)/gm)].map(m => m[1]),
    domain: block.match(/^\s*domain\s*:\s*(\S+)/m)?.[1] ?? null,
    scope: block.match(/^\s*if_index\s*:\s*([^\n]+)/m)?.[1]?.trim() ?? null,
    flags: block.match(/^\s*flags\s*:\s*([^\n]+)/m)?.[1]?.trim() ?? null,
    search: [...block.matchAll(/^\s*search domain\[\d+\]\s*:\s*(\S+)/gm)].map(m => m[1])
  })).filter(x => x.servers.length || x.domain);
}

export function parseProxy(text) {
  const top = text.split(/^\s*__SCOPED__\s*:/m, 1)[0];
  const values = Object.fromEntries([...top.matchAll(/^\s*([A-Za-z]+)\s*:\s*([^\r\n]+)$/gm)].map(m => [m[1], m[2].trim()]));
  return {
    pac: values.ProxyAutoConfigEnable === '1' || values.ProxyAutoDiscoveryEnable === '1',
    scoped: text.includes('__SCOPED__'),
    endpoints: ['HTTP', 'HTTPS', 'SOCKS'].filter(k => values[k + 'Enable'] === '1')
      .map(kind => ({ kind, host: values[kind + 'Proxy'] ?? null, port: Number(values[kind + 'Port']) || null }))
  };
}

function parseRoute(text) {
  const fields = Object.fromEntries([...text.matchAll(/^\s*(interface|gateway|flags):\s*([^\n]+)/gm)].map(m => [m[1], m[2].trim()]));
  return fields.interface ? { interface: fields.interface, gateway: fields.gateway || null, flags: fields.flags || '' } : null;
}

async function command(path, args) {
  try { return { text: (await execFile(path, args, { timeout: 3500, maxBuffer: 512000 })).stdout }; }
  catch (error) { return { error: error.killed ? '命令超时' : String(error.code ?? '读取失败') }; }
}

export async function localSnapshot() {
  if (platform() !== 'darwin') throw new Error('首版支持 macOS，请在目标 Mac 的本地 Codex 运行。');
  const [dns, proxy, v4, v6, r4, r6] = await Promise.all([
    command('/usr/sbin/scutil', ['--dns']),
    command('/usr/sbin/scutil', ['--proxy']),
    command('/sbin/route', ['-n', 'get', '-inet', 'default']),
    command('/sbin/route', ['-n', 'get', '-inet6', 'default']),
    command('/sbin/route', ['-n', 'get', '-inet', '1.1.1.1']),
    command('/sbin/route', ['-n', 'get', '-inet6', '2606:4700::1111'])
  ]);
  return {
    platform: platform(), architecture: arch(), kernel: release(),
    interfaces: Object.entries(networkInterfaces()).map(([name, addresses]) => ({
      name, tunnel: tunnelInterface.test(name),
      addresses: addresses.filter(x => !x.internal).map(x => ({
        family: x.family, ip: x.address
      }))
    })).filter(x => x.addresses.length),
    routes: { ipv4: parseRoute(v4.text || ''), ipv6: parseRoute(v6.text || ''),
      sample4: parseRoute(r4.text || ''), sample6: parseRoute(r6.text || '') },
    dns: dns.text === undefined ? null : parseDns(dns.text),
    proxy: proxy.text === undefined ? null : parseProxy(proxy.text),
    errors: { dns: dns.error, proxy: proxy.error, ipv4: v4.error, ipv6: v6.error }
  };
}

export function selectPath(proxy, strategy, routes = {}) {
  if (strategy === 'system-route') return { kind: 'route' };
  if (tunnelInterface.test(routes.sample4?.interface || '')) return { kind: 'route' };
  if (!proxy) return { kind: 'blocked', reason: '无法读取系统代理。可检查后明确选择「按系统路由」。' };
  if (proxy.pac) return { kind: 'blocked', reason: '检测到 PAC／自动代理。请确认探测路径，或选择「按系统路由」。' };
  if (!proxy.endpoints.length) return proxy.scoped ?
    { kind: 'blocked', reason: '系统包含接口专用代理。请确认路径，或选择「按系统路由」。' } : { kind: 'route' };
  const endpoint = proxy.endpoints.find(x => x.kind === 'HTTPS') || proxy.endpoints.find(x => x.kind === 'SOCKS');
  const host = endpoint?.host;
  if (!['127.0.0.1', 'localhost', '::1'].includes(host) || !Number.isInteger(endpoint?.port) || endpoint.port < 1 || endpoint.port > 65535)
    return { kind: 'blocked', reason: '未找到可自动使用的本机 HTTPS／SOCKS 代理。可手动选择「按系统路由」。' };
  return { kind: 'proxy', url: (endpoint.kind === 'SOCKS' ? 'socks5h://' : 'http://') +
    (host === '::1' ? '[::1]' : host) + ':' + endpoint.port };
}

export function parseHostAddresses(text) {
  const matches = text.matchAll(/^\s*(?:ip_address|ipv6_address):[ \t]*(\S+)/gm);
  return [...new Set([...matches].map(match => canonicalIP(match[1])).filter(Boolean))];
}

export function targetDnsVerdict(answers) {
  if (!answers.length) return 'unseen';
  const routed = answers.every(({ kind, route }) => kind === 'fake-ip' &&
    tunnelInterface.test(route?.interface || '') && /\bUP\b/.test(route.flags) && !/\b(?:REJECT|BLACKHOLE)\b/.test(route.flags));
  return routed ? 'expected' : 'unknown';
}

async function observeTargetDns() {
  const routes = new Map();
  function inspect(address) {
    if (!routes.has(address)) {
      const family = isIP(address);
      routes.set(address, command('/sbin/route', ['-n', 'get', family === 6 ? '-inet6' : '-inet', address]).then(result => ({
        ip: address, family, route: parseRoute(result.text || ''),
        kind: fakeIPs.check(address, family === 6 ? 'ipv6' : 'ipv4') ? 'fake-ip' : publicIP(address) ? 'public' : 'other'
      })));
    }
    return routes.get(address);
  }
  return Promise.all(targetSites.map(async ([name, hostname]) => {
    const started = Date.now();
    const result = await command('/usr/bin/dscacheutil', ['-q', 'host', '-a', 'name', hostname + '.']);
    const ms = Date.now() - started;
    const ips = parseHostAddresses(result.text || '');
    const answers = await Promise.all(ips.map(inspect));
    return { name, hostname, answers, ms, error: result.error || null, level: targetDnsVerdict(answers) };
  }));
}

async function http(url, { path, family, seconds = 5 } = {}) {
  const args = ['-q', '--silent', '--show-error', '--proto', '=https', '--connect-timeout', '3',
    '--max-time', String(seconds), '--max-filesize', '850000',
    '--write-out', '\n%{http_code} %{time_total}'];
  if (path?.kind === 'proxy') args.push('--proxy', path.url, '--noproxy', '');
  else {
    args.push('--proxy', '');
    if (family) args.push(family === 4 ? '-4' : '-6');
  }
  try {
    const { stdout } = await execFile(CURL, [...args, url], { timeout: (seconds + 1) * 1000, maxBuffer: 900000 });
    const split = stdout.lastIndexOf('\n');
    const [code, elapsed] = stdout.slice(split + 1).trim().split(/\s+/);
    if (code !== '200') return { error: 'HTTP ' + code };
    return { data: stdout.slice(0, split), ms: Math.round(Number(elapsed) * 1000) };
  } catch (e) {
    const code = e.code;
    const reason = /no route to host|network is unreachable/i.test(e.stderr || '') ? '无路由' :
      code === 6 ? 'DNS 解析失败' : code === 7 ? '连接失败' :
      code === 28 || e.killed ? '超时' : code === 60 || code === 35 ? 'TLS 失败' : '网络服务不可用';
    return { error: reason };
  }
}

const echos = {
  4: [['ipify', 'https://api.ipify.org'], ['icanhazip', 'https://ipv4.icanhazip.com']],
  6: [['ipify', 'https://api6.ipify.org'], ['icanhazip', 'https://ipv6.icanhazip.com']]
};
async function outlet(family, path) {
  const samples = await Promise.all(echos[family].map(async ([service, url]) => {
    const response = await http(url, { family, path });
    if (response.error) return { service, error: response.error };
    const ip = publicIP(response.data?.trim());
    return ip ? { service, ip, family: isIP(ip), ms: response.ms } : { service, error: '响应不含可用公网地址' };
  }));
  return { family, samples, ips: [] };
}

export async function observeDNS(seconds = 4.5) {
  const token = randomBytes(4).toString('hex');
  const name = token + '.test.dnscheck.tools';
  return new Promise(resolve => {
    const seen = new Map();
    const started = Date.now();
    let queryMs = null, queryStatus = '未发起', socket, done = false, socketError = null;
    function finish() {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (socket && socket.readyState < 2) socket.close();
      resolve({ resolvers: [...seen.values()], queryMs, queryStatus,
        error: seen.size ? null : socketError || '未收到权威服务器的解析器观测', durationMs: Date.now() - started });
    }
    const timer = setTimeout(finish, seconds * 1000);
    try {
      socket = new WebSocket('wss://ws.dnscheck.tools/watch/' + token, 'full');
      socket.addEventListener('open', () => {
        queryStatus = '已发起';
        const queryAt = Date.now();
        void command('/usr/bin/dns-sd', ['-Q', name, 'TXT']);
        command('/usr/bin/dscacheutil', ['-q', 'host', '-a', 'name', name]).then(res => {
          queryStatus = res.error ? '本机查询失败或超时' : res.text.trim() ? '收到本机 DNS 响应' : '本机未返回地址';
          queryMs = Date.now() - queryAt;
        });
      }, { once: true });
      socket.addEventListener('message', event => {
        if (typeof event.data !== 'string' || event.data.length > 65536 || seen.size >= 32) return;
        try {
          const data = JSON.parse(event.data);
          const ip = publicIP(data.remoteIp);
          if (ip && typeof data.msgText === 'string' && data.msgText.toLowerCase().includes(name))
            seen.set(ip, { ip, family: isIP(ip), upstreamTransport: ['UDP','TCP','TLS','QUIC','HTTPS'].includes(data.proto) ? data.proto : null });
        } catch { /* ignore unrelated or malformed observations */ }
      });
      socket.addEventListener('error', () => { socketError = '观测服务连接失败'; finish(); }, { once: true });
      socket.addEventListener('close', finish, { once: true });
    } catch { socketError = '观测服务连接失败'; finish(); }
  });
}

function score(value, limit = 100) {
  return Number.isFinite(value) && value >= 0 && value <= limit ? value : null;
}
const flag = value => typeof value === 'boolean' ? value : null;
const label = value => typeof value === 'string' ? value.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 110) : null;
const json = value => { try { return JSON.parse(value); } catch { return null; } };
export function parseReputation(provider, body, ip) {
  if (['Scamalytics', 'IP2Location'].includes(provider)) {
    const plain = body.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ');
    const matched = plain.match(/\bFraud Score\s*:?\s*(\d{1,3})\b/i);
    if (!matched || !plain.includes(ip)) return null;
    return { score: score(Number(matched[1]), provider === 'IP2Location' ? 99 : 100) };
  }
  const result = json(body);
  if (provider === 'Net.Coffee') {
    // The per-IP endpoint may omit an echoed address. Verify it whenever provided.
    if (!result || result.success === false || (result.ip != null && canonicalIP(result.ip) !== ip)) return null;
    const trust = score(result.trust_score);
    if (trust == null) return null;
    return {
      score: trust, datacenter: flag(result.is_datacenter), proxy: flag(result.is_proxy),
      vpn: flag(result.is_vpn), tor: flag(result.is_tor), abuse: flag(result.is_abuser),
      region: [...new Set([result.country, result.region, result.city].map(label).filter(Boolean))].join(' · ') || null,
      country: label(result.countryCode),
      asn: typeof result.asn === 'number' ? 'AS' + result.asn : label(result.asn),
      provider: label(result.asOrganization)
    };
  }
  if (!result || canonicalIP(result.ip) !== ip || result.success === false) return null;
  if (provider === 'FFraud') return {
    score: score(result.fraud_score), datacenter: flag(result.hosting),
    vpn: flag(result.vpn), proxy: flag(result.proxy), tor: flag(result.tor), abuse: flag(result.is_abuser),
    region: label(result.geo?.country), asn: typeof result.ASN === 'number' ? 'AS' + result.ASN : label(result.ASN),
    provider: label(result.organization)
  };
  if (provider === 'IPQuery') return {
    score: score(result.risk?.risk_score), datacenter: flag(result.risk?.is_datacenter),
    vpn: flag(result.risk?.is_vpn), proxy: flag(result.risk?.is_proxy), tor: flag(result.risk?.is_tor),
    region: [result.location?.country, result.location?.state].map(label).filter(Boolean).join(' · ') || null,
    country: label(result.location?.country_code), asn: label(result.isp?.asn), provider: label(result.isp?.isp || result.isp?.org)
  };
  return { score: score(result.health?.score), grade: label(result.health?.grade),
    lowCoverage: result.health?.coverage?.low === true };
}

const providers = [
  ['Scamalytics', ip => 'https://scamalytics.com/ip/' + ip],
  ['IP2Location', ip => 'https://www.ip2location.com/' + ip],
  ['FFraud', ip => 'https://api.ffraud.com/public/ip/' + ip],
  ['IPQuery', ip => 'https://api.ipquery.io/' + ip],
  ['ips.al', ip => 'https://ips.al/api/report/' + ip, 'reputation'],
  ['Net.Coffee', ip => 'https://ip.net.coffee/api/iprisk/' + encodeURIComponent(ip), 'reputation']
];
const cache = new Map();
async function lookup(ip, path) {
  const key = path.kind + '/' + ip;
  const prior = cache.get(key);
  if (prior && Date.now() - prior.at < 120000) return { ...prior, cached: true };
  const at = Date.now();
  const readings = await Promise.all(providers.map(async ([name, url, direction = 'risk']) => {
    const res = await http(url(ip), { path, seconds: 7 });
    const data = res.data ? parseReputation(name, res.data, ip) : null;
    return { name, direction, ...data,
      error: data?.score != null ? null : (res.error || '平台未返回数值') };
  }));
  const result = { ip, at, readings };
  if (cache.size >= 24) cache.delete(cache.keys().next().value);
  if (readings.some(reading => reading.score != null)) cache.set(key, result);
  return result;
}

export function evaluate({ exits, observedDns, policy, baseline, path, networkChanged }) {
  if (networkChanged || path.kind === 'blocked') return {
    dns: { level: 'unknown', text: '本次无法获得稳定可比较的网络观测。' },
    ipv6: { level: 'unknown', text: '本次无法获得稳定可比较的网络观测。' }
  };
  const resolverIps = observedDns.resolvers.map(x => x.ip);
  const comparable = policy.dnsExpected.length > 0 || (policy.expectProxy && baseline?.dns?.length > 0);
  const notAllowed = resolverIps.filter(ip => !policy.dnsExpected.includes(ip));
  const direct = notAllowed.filter(ip => baseline?.dns?.includes(ip));
  let dns = { level: 'unknown', text: '已观测解析器，需要配置预期解析器或保存直连基准才能判断泄漏。' };
  if (!resolverIps.length) dns = { level: 'unknown', text: observedDns.error || '没有解析器观测。' };
  else if (comparable && policy.expectProxy && direct.length)
    dns = { level: 'suspected', text: '观测到直连基准中的解析器，且未列入允许清单。' };
  else if (policy.dnsExpected.length && notAllowed.length)
    dns = { level: 'different', text: '外部观测包含未列入允许清单的解析器，可能存在合法转发或分流。' };
  else if (policy.dnsExpected.length)
    dns = { level: 'expected', text: '本次观测到的解析器均在允许清单内。' };
  else if (comparable) dns = { level: 'unknown', text: '未匹配直连基准，缺少允许清单，无法确认实际是否走了预期 DNS。' };

  const v6 = exits.find(x => x.family === 6);
  let ipv6;
  if (path.kind === 'proxy')
    ipv6 = { level: 'unknown', text: '本次 HTTP 探测经过显式代理，无法由此判断本机是否也存在 IPv6 旁路。' };
  else if (!v6?.ips.length)
    ipv6 = { level: 'unseen', text: '本次未测到公网 IPv6。请查看各探测点的失败原因。' };
  else if (policy.ipv6 === 'blocked')
    ipv6 = { level: 'suspected', text: '预期阻止公网 IPv6，但本次观测到可用 IPv6 出口。' };
  else if (policy.expectProxy && v6.ips.some(ip => !policy.ipv6Expected.includes(ip) && baseline?.ipv6?.includes(ip)))
    ipv6 = { level: 'suspected', text: 'IPv6 出口匹配直连基准，且不在允许清单内。' };
  else if (policy.ipv6Expected.length && v6.ips.every(ip => policy.ipv6Expected.includes(ip)))
    ipv6 = { level: 'expected', text: '本次观测到的 IPv6 出口均在允许清单内。' };
  else if (policy.ipv6Expected.length)
    ipv6 = { level: 'different', text: 'IPv6 出口偏离预期清单。需要核对节点是否轮换出口。' };
  else ipv6 = { level: 'unknown', text: '公网 IPv6 可用，缺少预期地址或可匹配的直连基准。' };
  return { dns, ipv6 };
}
const collectKey = s => JSON.stringify([s.routes, s.proxy, (s.dns || []).map(x => [x.servers,x.domain,x.scope])]);
export async function scan({ mode, strategy, policy, baseline, progress }) {
  const started = Date.now();
  progress('local');
  const local = await localSnapshot();
  const report = { mode, started, local };
  if (mode === 'local') return { ...report, finished: Date.now() };
  const path = selectPath(local.proxy, strategy, local.routes);
  const { url, ...pathInfo } = path;
  if (path.kind === 'blocked') return { ...report, path: pathInfo, finished: Date.now() };
  progress('outlets');
  const [exits, observedDns, sites] = await Promise.all([
    Promise.all([outlet(4, path), outlet(6, path)]), observeDNS(), observeTargetDns()
  ]);
  progress('reputation');
  const samples = exits.flatMap(x => x.samples);
  for (const exit of exits) exit.ips = [...new Set(samples.filter(x => x.family === exit.family).map(x => x.ip))];
  const ips = [...new Set(exits.flatMap(x => x.ips))];
  const reputation = await Promise.all(ips.map(ip => lookup(ip, path)));
  const networkChanged = collectKey(local) !== collectKey(await localSnapshot());
  const targetDns = { sites, level: !networkChanged && sites.every(site => site.level === 'expected') ? 'expected' : 'unknown' };
  return { ...report, path: pathInfo, exits, observedDns, targetDns, reputation, networkChanged,
    assessment: evaluate({ exits, observedDns, policy, baseline, path, networkChanged }), finished: Date.now() };
}

