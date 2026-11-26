'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseFirewall,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildPolicyCsv,
  buildPolicySummaryMarkdown,
} = require('../src/firewall');
const { FirewallViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parses sample rules.v4 with permissive INPUT, open SSH/DB, missing stateful, shadowed and unreachable rules', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'rules.v4'));
  const parsed = parseFirewall(buf, 'rules.v4');
  assert.equal(parsed.format, 'iptables-save');
  assert.equal(parsed.stats.tableCount, 2);
  assert.equal(parsed.stats.ruleCount, 8);
  const rules = new Set(parsed.findings.map((f) => f.rule));
  assert.ok(rules.has('permissive-input-policy'));
  assert.ok(rules.has('open-sensitive-port'));
  assert.ok(rules.has('missing-stateful-rule'));
  assert.ok(rules.has('shadowed-rule'));
  assert.ok(rules.has('unreachable-after-drop'));
});

test('parses clean hardened nftables.conf with zero findings', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'nftables.conf'));
  const parsed = parseFirewall(buf, 'nftables.conf');
  assert.equal(parsed.format, 'nftables');
  assert.equal(parsed.stats.tableCount, 1);
  assert.equal(parsed.stats.chainCount, 3);
  assert.equal(parsed.stats.ruleCount, 4);
  assert.equal(parsed.findings.length, 0);
});

test('parses plain iptables CLI script with -P and -A rules', () => {
  const script = `
iptables -P INPUT DROP
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT
`;
  const parsed = parseFirewall(script, 'fw.iptables');
  assert.equal(parsed.format, 'iptables');
  assert.equal(parsed.stats.ruleCount, 2);
  assert.equal(parsed.findings.length, 0);
});

test('FirewallViewModel filters by target, exposed ports, shadowed rules and text', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'rules.v4'));
  const parsed = parseFirewall(buf, 'rules.v4');
  const vm = new FirewallViewModel(parsed, 'rules.v4', buf.length);
  assert.equal(vm.setFilter({ text: '', kind: 'exposed' }), 2);
  assert.equal(vm.setFilter({ text: '', kind: 'shadowed' }), 2);
  assert.equal(vm.setFilter({ text: '', kind: 'nat' }), 1);
  assert.equal(vm.setFilter({ text: '5432', kind: '' }), 1);
  const det = vm.detail(2);
  assert.ok(det && det.raw.includes('--dport 22'));
});

test('Pro report builders produce policy audit, diff, CSV and Markdown summary', () => {
  const baseline = parseFirewall(fs.readFileSync(path.join(__dirname, '..', 'samples', 'rules.v4')), 'rules.v4');
  const target = parseFirewall(fs.readFileSync(path.join(__dirname, '..', 'samples', 'nftables.conf')), 'nftables.conf');
  const audit = buildAuditMarkdown([{ fileName: 'rules.v4', parsed: baseline }]);
  assert.match(audit, /Firewall Policy & Exposure Audit/);
  assert.match(audit, /open-sensitive-port/);
  const diff = buildDiffMarkdown('rules.v4', baseline, 'nftables.conf', target);
  assert.match(diff, /Chain Policy Changes/);
  const csv = buildPolicyCsv(baseline);
  assert.match(csv, /^line,family,table,chain,action,target,protocol,src,dst,dport/);
  const md = buildPolicySummaryMarkdown(baseline, 'rules.v4');
  assert.match(md, /### Chain Policies/);
});

test('editorHtml enforces strict CSP with nonce and no unsafe-inline', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'rules.v4', nonce: 'ipt123' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-ipt123'/);
  assert.doesNotMatch(csp('vscode-webview://test', 'ipt123'), /unsafe-inline/);
});
