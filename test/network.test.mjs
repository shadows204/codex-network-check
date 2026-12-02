import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalIP, publicIP, parseDns, parseProxy, selectPath, parseReputation, evaluate, parseHostAddresses, targetDnsVerdict } from '../src/network.mjs';
import { defaults, normalizePolicy } from '../src/storage.mjs';

test('parses global and interface-scoped DNS, including trailing resolver', () => {
  const dns = parseDns('DNS configuration\n\nresolver #1\n  search domain[0] : internal.example\n  nameserver[0] : 192.168.1.1\n  flags : Request A records\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  domain : corp.example\n  nameserver[0] : fe80::1%en0\n  if_index : 9 (en0)\n');
  assert.equal(dns.length, 2);
  assert.equal(dns[0].search[0], 'internal.example');
  assert.equal(dns[1].scope, '9 (en0)');
  assert.equal(dns[1].servers[0], 'fe80::1%en0');
});

test('automatic selection prioritizes a routed tunnel, otherwise honors safe loopback proxies', () => {
  const proxy = parseProxy('<dictionary> {\n  HTTPSEnable : 1\n  HTTPSProxy : 127.0.0.1\n  HTTPSPort : 7890\n}');
  assert.deepEqual(selectPath(proxy, 'automatic'), { kind: 'proxy', url: 'http://127.0.0.1:7890' });
  assert.equal(selectPath(proxy, 'automatic', { sample4: { interface: 'utun4' } }).kind, 'route');
  assert.equal(selectPath({ ...proxy, pac: true }, 'automatic').kind, 'blocked');
  assert.equal(selectPath({ ...proxy, endpoints: [{kind:'HTTPS', host:'corp.example',port:443}] }, 'automatic').kind, 'blocked');
});

test('reputation preserves a real zero and rejects unrelated answers', () => {
  assert.equal(parseReputation('IPQuery', '{"ip":"8.8.8.8","risk":{"risk_score":0}}','8.8.8.8').score, 0);
  assert.equal(parseReputation('FFraud', '{"ip":"8.8.8.8","fraud_score":90}','1.1.1.1'), null);
  assert.equal(parseReputation('IP2Location','<b>Fraud Score</b> 99 8.8.8.8','8.8.8.8').score, 99);
});

test('Net.Coffee preserves upstream trust scores and rejects mismatches or invalid data', () => {
  const profile = { trust_score: 0, is_datacenter: true, is_proxy: false,
    country: 'United States', region: 'California', city: 'Los Angeles', asn: 13335, asOrganization: 'Cloudflare' };
  const parsed = parseReputation('Net.Coffee', JSON.stringify(profile), '1.1.1.1');
  assert.equal(parsed.score, 0);
  assert.equal(parsed.datacenter, true);
  assert.equal(parsed.proxy, false);
  assert.equal(parsed.asn, 'AS13335');
  assert.equal(parsed.region, 'United States · California · Los Angeles');
  const ipv6 = parseReputation('Net.Coffee', JSON.stringify({ ...profile, ip: '2606:4700:4700:0::1111' }), '2606:4700:4700::1111');
  assert.equal(ipv6.score, 0);
  assert.equal(parseReputation('Net.Coffee', JSON.stringify({ ...profile, ip: '8.8.8.8' }), '1.1.1.1'), null);
  assert.equal(parseReputation('Net.Coffee', '{"trust_score":101}', '1.1.1.1'), null);
  assert.equal(parseReputation('Net.Coffee', '<html>unavailable</html>', '1.1.1.1'), null);
});

test('leak assessment keeps missing observations, explicit proxies and network changes inconclusive', () => {
  const input = {
    exits: [{family: 6, ips:['2001:4860::1']}], observedDns:{resolvers:[]}, path:{kind:'route'},
    policy:{...defaults, ipv6:'blocked'}, baseline:null
  };
  assert.equal(evaluate(input).ipv6.level, 'suspected');
  assert.equal(evaluate(input).dns.level, 'unknown');
  assert.equal(evaluate({...input, path:{kind:'proxy'}}).ipv6.level, 'unknown');
  assert.equal(evaluate({...input, networkChanged:true}).ipv6.level, 'unknown');
  assert.equal(evaluate({...input, exits:[]}).ipv6.level, 'unseen');
});

test('a public resolver is accepted by policy, unrelated networks do not prove leakage', () => {
  const x = {
    exits: [{family: 6, ips:['2001:4860::1']}],
    observedDns:{resolvers:[{ip:'8.8.8.8'}]},
    path:{kind:'route'}, policy:{...defaults, dnsExpected:['8.8.8.8'], expectProxy:true},
    baseline:{dns:['1.1.1.1'], ipv6:['2001:4860::1']}
  };
  assert.equal(evaluate(x).dns.level, 'expected');
  assert.equal(evaluate(x).ipv6.level, 'suspected');
  x.observedDns.resolvers = [{ip:'9.9.9.9'}];
  assert.equal(evaluate(x).dns.level, 'different');
  x.observedDns.resolvers = [{ip:'1.1.1.1'}];
  assert.equal(evaluate(x).dns.level, 'suspected');
});
test('validates and normalizes expected addresses', () => {
  assert.equal(canonicalIP('2001:0DB8:0:0:0:0:0:1'), '2001:db8::1');
  assert.deepEqual(normalizePolicy({ dnsExpected:['bad','8.8.8.8','8.8.8.8'], ipv6Expected:['1.1.1.1','2001:db8::1'] }),
    {...defaults, dnsExpected:['8.8.8.8'], ipv6Expected:['2001:db8::1']});
});


test('public address filters separate IPv4 and IPv6, including mapped addresses', () => {
  assert.equal(publicIP('8.8.8.8'), '8.8.8.8');
  assert.equal(publicIP('2001:4860::1'), '2001:4860::1');
  assert.equal(publicIP('192.168.1.1'), null);
  assert.equal(publicIP('::ffff:8.8.8.8'), null);
  assert.equal(publicIP('fe80::1'), null);
});

test('target DNS requires every answer to be a Fake-IP routed to a working tunnel', () => {
  assert.deepEqual(parseHostAddresses('name: github.com\n' +
    'ip_address: 198.18.0.2\nip_address: 198.18.0.2\nipv6_address: FDFE:dcba:9876:0::2\nipv6_address:\n'),
  ['198.18.0.2', 'fdfe:dcba:9876::2']);
  const tunneled = { kind: 'fake-ip', route: { interface: 'utun4', flags: '<UP,GATEWAY>' } };
  assert.equal(targetDnsVerdict([tunneled]), 'expected');
  assert.equal(targetDnsVerdict([tunneled, { kind: 'public', route: tunneled.route }]), 'unknown');
  assert.equal(targetDnsVerdict([{ ...tunneled, route: null }]), 'unknown');
  assert.equal(targetDnsVerdict([{ ...tunneled, route: { interface: 'en0', flags: '<UP>' } }]), 'unknown');
  assert.equal(targetDnsVerdict([{ ...tunneled, route: { interface: 'utun4', flags: '<UP,BLACKHOLE>' } }]), 'unknown');
  assert.equal(targetDnsVerdict([]), 'unseen');
});
