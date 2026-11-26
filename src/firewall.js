'use strict';
// Offline parser and static analyzer for iptables-save, iptables CLI scripts, and nftables configs.
// Zero shell, root, network or cloud calls.

const SENSITIVE_PORTS = {
  22: 'SSH',
  23: 'Telnet',
  3306: 'MySQL',
  3389: 'RDP',
  5432: 'PostgreSQL',
  6379: 'Redis',
  9200: 'Elasticsearch',
  27017: 'MongoDB',
};

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) return line.slice(0, i);
  }
  return line;
}

function tokenize(line) {
  const out = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) { out.push(cur); cur = ''; }
    } else {
      cur += ch;
    }
  }
  if (cur) out.push(cur);
  return out;
}

function isAnyCidr(cidr) {
  const v = String(cidr || '').trim().toLowerCase();
  return !v || v === 'any' || v === '0.0.0.0/0' || v === '::/0' || v === '0.0.0.0' || v === '::';
}

function parsePortList(portStr) {
  const s = String(portStr || '').trim();
  if (!s || s === 'any') return [];
  const ports = new Set();
  for (const part of s.replace(/[{}]/g, '').split(',')) {
    const p = part.trim();
    if (!p) continue;
    const range = p.match(/^(\d+)[:-](\d+)$/);
    if (range) {
      const a = Number(range[1]);
      const b = Number(range[2]);
      for (const sp of Object.keys(SENSITIVE_PORTS).map(Number)) {
        if (sp >= a && sp <= b) ports.add(sp);
      }
      ports.add(a);
    } else if (/^\d+$/.test(p)) {
      ports.add(Number(p));
    } else if (p === 'ssh') {
      ports.add(22);
    } else if (p === 'http') {
      ports.add(80);
    } else if (p === 'https') {
      ports.add(443);
    } else if (p === 'mysql') {
      ports.add(3306);
    } else if (p === 'postgresql') {
      ports.add(5432);
    }
  }
  return [...ports];
}

function isUnconditionalRule(r) {
  return (
    (!r.protocol || r.protocol === 'all' || r.protocol === 'any')
    && isAnyCidr(r.src)
    && isAnyCidr(r.dst)
    && (!r.dport || r.dport === 'any')
    && (!r.sport || r.sport === 'any')
    && !r.inIface
    && !r.outIface
    && !r.state
    && /^(DROP|REJECT|ACCEPT)$/i.test(r.target)
  );
}

function ruleCovers(earlier, later) {
  if (earlier.table !== later.table || earlier.chain !== later.chain) return false;
  if (!/^(ACCEPT|DROP|REJECT)$/i.test(earlier.target)) return false;
  // Earlier must have no stateful constraint unless later has the same
  if (earlier.state && earlier.state !== later.state) return false;
  // Interfaces
  if (earlier.inIface && earlier.inIface !== later.inIface) return false;
  if (earlier.outIface && earlier.outIface !== later.outIface) return false;
  // Protocol
  const ep = (earlier.protocol || 'all').toLowerCase();
  const lp = (later.protocol || 'all').toLowerCase();
  if (ep !== 'all' && ep !== 'any' && ep !== lp) return false;
  // Source & destination
  if (!isAnyCidr(earlier.src) && earlier.src !== later.src) return false;
  if (!isAnyCidr(earlier.dst) && earlier.dst !== later.dst) return false;
  // Destination port
  if (earlier.dport && earlier.dport !== 'any' && earlier.dport !== later.dport) return false;
  if (earlier.sport && earlier.sport !== 'any' && earlier.sport !== later.sport) return false;
  return true;
}

function parseIptablesRuleTokens(tokens, lineNo, table, family, raw) {
  let chain = '';
  let protocol = 'all';
  let inIface = '';
  let outIface = '';
  let src = '0.0.0.0/0';
  let dst = '0.0.0.0/0';
  let sport = '';
  let dport = '';
  let state = '';
  let target = '';
  let comment = '';
  let negated = false;

  if (family === 'ip6') {
    src = '::/0';
    dst = '::/0';
  }

  for (let i = 0; i < tokens.length; i += 1) {
    const tk = tokens[i];
    if (tk === '!') { negated = true; continue; }
    const next = () => (i + 1 < tokens.length ? tokens[++i] : '');
    if (tk === '-t' || tk === '--table') {
      table = next() || table;
    } else if (tk === '-A' || tk === '--append' || tk === '-I' || tk === '--insert') {
      chain = next();
      if (tk === '-I' && i + 1 < tokens.length && /^\d+$/.test(tokens[i + 1])) i += 1;
    } else if (tk === '-p' || tk === '--protocol') {
      protocol = (negated ? '!' : '') + next();
    } else if (tk === '-i' || tk === '--in-interface') {
      inIface = (negated ? '!' : '') + next();
    } else if (tk === '-o' || tk === '--out-interface') {
      outIface = (negated ? '!' : '') + next();
    } else if (tk === '-s' || tk === '--source') {
      src = (negated ? '!' : '') + next();
    } else if (tk === '-d' || tk === '--destination') {
      dst = (negated ? '!' : '') + next();
    } else if (tk === '--dport' || tk === '--dports' || tk === '--destination-port') {
      dport = next();
    } else if (tk === '--sport' || tk === '--sports' || tk === '--source-port') {
      sport = next();
    } else if (tk === '--ctstate' || tk === '--state') {
      state = next();
    } else if (tk === '-j' || tk === '--jump' || tk === '-g' || tk === '--goto') {
      target = next();
    } else if (tk === '--comment') {
      comment = next();
    }
    negated = false;
  }

  if (!chain) return null;
  const action = /^(ACCEPT|DROP|REJECT|LOG|MASQUERADE|SNAT|DNAT|REDIRECT|RETURN)$/i.test(target)
    ? target.toUpperCase()
    : (target || 'RULE');

  return {
    line: lineNo,
    table,
    family,
    chain,
    protocol: protocol || 'all',
    inIface,
    outIface,
    src,
    dst,
    sport,
    dport,
    state,
    target: target || 'NONE',
    action,
    comment,
    raw: raw.trim(),
  };
}

function parseNftables(lines) {
  const tablesMap = new Map();
  const chains = [];
  const rules = [];
  let curTable = null;
  let curChain = null;
  let braceDepth = 0;
  let tableDepth = -1;
  let chainDepth = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];
    const clean = stripInlineComment(raw).trim();
    if (!clean) continue;

    const opens = (clean.match(/\{/g) || []).length;
    const closes = (clean.match(/\}/g) || []).length;

    const tblMatch = clean.match(/^table\s+(?:(ip|ip6|inet|arp|bridge|netdev)\s+)?([A-Za-z0-9_.-]+)\s*\{?/i);
    if (tblMatch) {
      const family = (tblMatch[1] || 'ip').toLowerCase();
      const name = tblMatch[2];
      const key = `${family}:${name}`;
      if (!tablesMap.has(key)) {
        tablesMap.set(key, { name, family, line: lineNo, chains: [], ruleCount: 0 });
      }
      curTable = tablesMap.get(key);
      braceDepth += opens - closes;
      tableDepth = braceDepth;
      continue;
    }

    const chainMatch = clean.match(/^chain\s+([A-Za-z0-9_.-]+)\s*\{?/i);
    if (chainMatch && curTable) {
      const ch = {
        table: curTable.name,
        family: curTable.family,
        name: chainMatch[1],
        policy: 'none',
        hook: '',
        priority: '',
        line: lineNo,
        ruleCount: 0,
        isBase: false,
      };
      chains.push(ch);
      curTable.chains.push(ch.name);
      curChain = ch;
      braceDepth += opens - closes;
      chainDepth = braceDepth;
      continue;
    }

    if (curChain) {
      const typeMatch = clean.match(/^type\s+(\w+)\s+hook\s+(\w+)\s+priority\s+([^;]+);\s*(?:policy\s+(\w+);)?/i);
      if (typeMatch) {
        curChain.isBase = true;
        curChain.hook = typeMatch[2].toUpperCase();
        curChain.priority = typeMatch[3].trim();
        if (typeMatch[4]) curChain.policy = typeMatch[4].toUpperCase();
        braceDepth += opens - closes;
        if (braceDepth < chainDepth) curChain = null;
        if (braceDepth < tableDepth) curTable = null;
        continue;
      }
      const polMatch = clean.match(/^policy\s+(\w+)\s*;?/i);
      if (polMatch) {
        curChain.policy = polMatch[1].toUpperCase();
        braceDepth += opens - closes;
        if (braceDepth < chainDepth) curChain = null;
        if (braceDepth < tableDepth) curTable = null;
        continue;
      }
      if (clean !== '}' && !clean.startsWith('}')) {
        const stripped = clean.replace(/;$/, '').trim();
        const commentM = stripped.match(/comment\s+"([^"]+)"/i);
        const comment = commentM ? commentM[1] : '';
        const protoM = stripped.match(/\b(tcp|udp|icmpv6|icmp)\b/i);
        const protocol = protoM ? protoM[1].toLowerCase() : 'all';
        const dportM = stripped.match(/\bdport\s+(\{[^}]+\}|[0-9,:-]+|[a-z0-9_-]+)/i);
        const sportM = stripped.match(/\bsport\s+(\{[^}]+\}|[0-9,:-]+|[a-z0-9_-]+)/i);
        const saddrM = stripped.match(/\bsaddr\s+([0-9a-fA-F.:/]+)/i);
        const daddrM = stripped.match(/\bdaddr\s+([0-9a-fA-F.:/]+)/i);
        const iifM = stripped.match(/\biif(?:name)?\s+"?([^"\s;]+)"?/i);
        const oifM = stripped.match(/\boif(?:name)?\s+"?([^"\s;]+)"?/i);
        const stateM = stripped.match(/\bct\s+state\s+(\{[^}]+\}|[a-z,]+)/i);
        const verdictM = stripped.match(/\b(accept|drop|reject|masquerade|snat|dnat|redirect|return|jump\s+\S+|goto\s+\S+|log)\b/i);
        const target = verdictM ? verdictM[1].toUpperCase() : 'RULE';
        const action = target.split(/\s+/)[0];

        rules.push({
          line: lineNo,
          table: curTable.name,
          family: curTable.family,
          chain: curChain.name,
          protocol,
          inIface: iifM ? iifM[1] : '',
          outIface: oifM ? oifM[1] : '',
          src: saddrM ? saddrM[1] : (curTable.family === 'ip6' ? '::/0' : '0.0.0.0/0'),
          dst: daddrM ? daddrM[1] : (curTable.family === 'ip6' ? '::/0' : '0.0.0.0/0'),
          sport: sportM ? sportM[1] : '',
          dport: dportM ? dportM[1] : '',
          state: stateM ? stateM[1].replace(/[{}]/g, '').replace(/\s+/g, '') : '',
          target,
          action,
          comment,
          raw: stripped,
        });
        curChain.ruleCount += 1;
        curTable.ruleCount += 1;
      }
    }

    braceDepth += opens - closes;
    if (braceDepth < chainDepth) { curChain = null; chainDepth = -1; }
    if (braceDepth < tableDepth) { curTable = null; tableDepth = -1; }
  }

  return { format: 'nftables', tables: [...tablesMap.values()], chains, rules };
}

function parseIptables(lines, fileName) {
  const isV6 = /v6|ip6/i.test(fileName || '');
  const defaultFamily = isV6 ? 'ip6' : 'ip';
  const tablesMap = new Map();
  const chainsMap = new Map();
  const rules = [];
  let curTable = 'filter';
  let format = 'iptables';

  const ensureTable = (name, family, lineNo) => {
    const key = `${family}:${name}`;
    if (!tablesMap.has(key)) {
      tablesMap.set(key, { name, family, line: lineNo, chains: [], ruleCount: 0 });
    }
    return tablesMap.get(key);
  };

  const ensureChain = (table, family, name, lineNo, policy = '-') => {
    const key = `${family}:${table}:${name}`;
    if (!chainsMap.has(key)) {
      const ch = {
        table,
        family,
        name,
        policy,
        hook: /^(INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)$/.test(name) ? name : '',
        priority: '',
        line: lineNo,
        ruleCount: 0,
        isBase: /^(INPUT|OUTPUT|FORWARD|PREROUTING|POSTROUTING)$/.test(name),
      };
      chainsMap.set(key, ch);
      const t = ensureTable(table, family, lineNo);
      if (!t.chains.includes(name)) t.chains.push(name);
    } else if (policy && policy !== '-') {
      chainsMap.get(key).policy = policy;
    }
    return chainsMap.get(key);
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];
    const clean = stripInlineComment(raw).trim();
    if (!clean) continue;

    if (clean.startsWith('*')) {
      format = 'iptables-save';
      curTable = clean.slice(1).trim() || 'filter';
      ensureTable(curTable, defaultFamily, lineNo);
      continue;
    }
    if (clean === 'COMMIT') continue;

    const chainDecl = clean.match(/^:([A-Za-z0-9_.-]+)\s+(ACCEPT|DROP|REJECT|-)(?:\s+\[\d+:\d+\])?/i);
    if (chainDecl) {
      format = 'iptables-save';
      ensureChain(curTable, defaultFamily, chainDecl[1], lineNo, chainDecl[2].toUpperCase());
      continue;
    }

    const tokens = tokenize(clean);
    if (!tokens.length) continue;

    let fam = defaultFamily;
    let startIdx = 0;
    if (/^(sudo)$/i.test(tokens[0])) startIdx += 1;
    if (/^(ip6tables)$/i.test(tokens[startIdx])) { fam = 'ip6'; startIdx += 1; }
    else if (/^(iptables)$/i.test(tokens[startIdx])) { fam = 'ip'; startIdx += 1; }

    const rest = tokens.slice(startIdx);
    if (!rest.length) continue;

    // Default policy CLI command: iptables -P INPUT DROP
    const pIdx = rest.indexOf('-P');
    if (pIdx !== -1 && rest.length >= pIdx + 3) {
      let tName = curTable;
      const tIdx = rest.indexOf('-t');
      if (tIdx !== -1 && rest[tIdx + 1]) tName = rest[tIdx + 1];
      ensureChain(tName, fam, rest[pIdx + 1], lineNo, rest[pIdx + 2].toUpperCase());
      continue;
    }

    if (rest.includes('-A') || rest.includes('--append') || rest.includes('-I') || rest.includes('--insert')) {
      const rule = parseIptablesRuleTokens(rest, lineNo, curTable, fam, clean);
      if (rule) {
        const tbl = ensureTable(rule.table, rule.family, lineNo);
        const ch = ensureChain(rule.table, rule.family, rule.chain, lineNo);
        rules.push(rule);
        ch.ruleCount += 1;
        tbl.ruleCount += 1;
      }
    }
  }

  return { format, tables: [...tablesMap.values()], chains: [...chainsMap.values()], rules };
}

function parseFirewall(input, fileName = 'rules.v4') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);

  const isNft = /\.nft$/i.test(fileName)
    || /nftables/i.test(fileName)
    || /^\s*(?:table\s+(?:inet|ip|ip6|bridge|arp|netdev)\s+|flush\s+ruleset)/m.test(text);

  const rawParsed = isNft ? parseNftables(lines) : parseIptables(lines, fileName);
  const { format, tables, chains } = rawParsed;
  const findings = [];
  const exposedPorts = [];

  // Index rules and analyze per table+chain
  const byChain = new Map();
  const rows = rawParsed.rules.map((r, idx) => {
    const row = {
      ...r,
      index: idx + 1,
      shadowedBy: null,
      unreachableAfter: null,
      isExposed: false,
      exposedLabel: '',
      findings: [],
      errorCount: 0,
      warningCount: 0,
      attrs: [
        { key: 'Table', value: `${r.family}:${r.table}` },
        { key: 'Chain', value: r.chain },
        { key: 'Target / Action', value: r.target },
        { key: 'Protocol', value: r.protocol },
        { key: 'Source CIDR', value: r.src },
        { key: 'Destination CIDR', value: r.dst },
        { key: 'Destination Port', value: r.dport || '(any)' },
        { key: 'Source Port', value: r.sport || '(any)' },
        { key: 'In Interface', value: r.inIface || '(any)' },
        { key: 'Out Interface', value: r.outIface || '(any)' },
        { key: 'Conntrack State', value: r.state || '(none)' },
        { key: 'Comment', value: r.comment || '(none)' },
      ],
    };
    const key = `${r.family}:${r.table}:${r.chain}`;
    if (!byChain.has(key)) byChain.set(key, []);
    byChain.get(key).push(row);
    return row;
  });

  // 1. Check default policies on INPUT / FORWARD
  for (const ch of chains) {
    const isInput = ch.name.toUpperCase() === 'INPUT' || ch.hook === 'INPUT';
    const isForward = ch.name.toUpperCase() === 'FORWARD' || ch.hook === 'FORWARD';
    const isFilter = ch.table === 'filter' || ch.family === 'inet';
    if (isInput && isFilter && ch.policy === 'ACCEPT') {
      findings.push({
        severity: 'error',
        category: 'Policy',
        rule: 'permissive-input-policy',
        line: ch.line,
        section: `${ch.table}/${ch.name}`,
        message: `Default policy on ${ch.name} chain is ACCEPT. Set policy to DROP and allow only required services.`,
      });
    }
    if (isForward && isFilter && ch.policy === 'ACCEPT' && ch.ruleCount === 0) {
      findings.push({
        severity: 'warning',
        category: 'Policy',
        rule: 'permissive-forward-policy',
        line: ch.line,
        section: `${ch.table}/${ch.name}`,
        message: `Default policy on ${ch.name} chain is ACCEPT with no filtering rules.`,
      });
    }
  }

  // 2. Per-chain stateful check, shadowed rules, unreachable rules, and 0.0.0.0/0 sensitive port exposure
  for (const ch of chains) {
    const key = `${ch.family}:${ch.table}:${ch.chain || ch.name}`;
    const cRules = byChain.get(key) || [];
    const isInput = ch.name.toUpperCase() === 'INPUT' || ch.hook === 'INPUT';
    const isFilter = ch.table === 'filter' || ch.family === 'inet';

    if (isInput && isFilter && cRules.length > 0) {
      const hasStateful = cRules.some((r) => /established/i.test(r.state) && /accept/i.test(r.action));
      if (!hasStateful) {
        findings.push({
          severity: 'warning',
          category: 'Stateful',
          rule: 'missing-stateful-rule',
          line: ch.line,
          section: `${ch.table}/${ch.name}`,
          message: `No ESTABLISHED,RELATED accept rule found in ${ch.name}. Return traffic for outbound connections may break under DROP policy.`,
        });
      }
    }

    let firstUnconditional = null;
    for (let i = 0; i < cRules.length; i += 1) {
      const r = cRules[i];

      // Check unreachable after unconditional DROP/REJECT/ACCEPT
      if (firstUnconditional) {
        r.unreachableAfter = firstUnconditional.line;
        const f = {
          severity: 'warning',
          category: 'Reachability',
          rule: 'unreachable-after-drop',
          line: r.line,
          section: `${r.table}/${r.chain}`,
          message: `Rule is unreachable after unconditional ${firstUnconditional.target} at line ${firstUnconditional.line}.`,
        };
        r.findings.push(f);
        r.warningCount += 1;
        findings.push(f);
      } else {
        // Check shadowed by earlier broader rule
        for (let j = 0; j < i; j += 1) {
          if (ruleCovers(cRules[j], r)) {
            r.shadowedBy = cRules[j].line;
            const f = {
              severity: 'warning',
              category: 'Shadowed',
              rule: 'shadowed-rule',
              line: r.line,
              section: `${r.table}/${r.chain}`,
              message: `Rule is shadowed by broader ${cRules[j].target} rule at line ${cRules[j].line}.`,
            };
            r.findings.push(f);
            r.warningCount += 1;
            findings.push(f);
            break;
          }
        }
      }

      if (!firstUnconditional && isUnconditionalRule(r)) {
        firstUnconditional = r;
      }

      // Check exposed sensitive ports from 0.0.0.0/0 or ::/0
      if (r.action === 'ACCEPT' && isAnyCidr(r.src)) {
        const ports = parsePortList(r.dport);
        for (const p of ports) {
          exposedPorts.push({
            index: r.index,
            line: r.line,
            table: r.table,
            chain: r.chain,
            protocol: r.protocol,
            port: p,
            service: SENSITIVE_PORTS[p] || (p === 80 ? 'HTTP' : p === 443 ? 'HTTPS' : `port/${p}`),
            src: r.src,
            sensitive: Boolean(SENSITIVE_PORTS[p]),
          });
          if (SENSITIVE_PORTS[p]) {
            r.isExposed = true;
            r.exposedLabel = `${SENSITIVE_PORTS[p]} (${p})`;
            const f = {
              severity: 'error',
              category: 'Exposure',
              rule: 'open-sensitive-port',
              line: r.line,
              section: `${r.table}/${r.chain}`,
              message: `Port ${p} (${SENSITIVE_PORTS[p]}) is open to ${r.src}. Restrict source CIDR to trusted management or VPN subnets.`,
            };
            r.findings.push(f);
            r.errorCount += 1;
            findings.push(f);
          }
        }
      }
    }
  }

  const acceptCount = rows.filter((r) => r.action === 'ACCEPT').length;
  const dropCount = rows.filter((r) => r.action === 'DROP' || r.action === 'REJECT').length;
  const natCount = rows.filter((r) => /^(MASQUERADE|SNAT|DNAT|REDIRECT)$/.test(r.action) || r.table === 'nat').length;
  const shadowedCount = rows.filter((r) => r.shadowedBy || r.unreachableAfter).length;
  const exposedSensitiveCount = exposedPorts.filter((e) => e.sensitive).length;
  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    title: fileName,
    format,
    totalLines: lines.length,
    tables,
    chains,
    rows,
    exposedPorts,
    findings,
    stats: {
      tableCount: tables.length,
      chainCount: chains.length,
      ruleCount: rows.length,
      acceptCount,
      dropCount,
      natCount,
      shadowedCount,
      exposedCount: exposedPorts.length,
      exposedSensitiveCount,
      findingErrors,
      findingWarnings,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# Firewall Policy & Exposure Audit',
    '',
    `Generated locally (offline, zero root or network calls). Files audited: **${entries.length}**.`,
    '',
  ];
  let totalErrors = 0;
  let totalWarnings = 0;
  let totalRules = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
    totalRules += e.parsed.stats.ruleCount;
  }
  lines.push(`- **Total rules:** ${totalRules}`);
  lines.push(`- **Errors:** ${totalErrors}`);
  lines.push(`- **Warnings:** ${totalWarnings}`);
  lines.push('');

  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName} (${p.format})`);
    lines.push('');
    lines.push(`Tables: ${p.stats.tableCount} | Chains: ${p.stats.chainCount} | Rules: ${p.stats.ruleCount} | Shadowed/Unreachable: ${p.stats.shadowedCount} | Sensitive exposures: ${p.stats.exposedSensitiveCount}`);
    lines.push('');
    if (p.chains.length) {
      lines.push('### Chain Policies');
      lines.push('');
      lines.push('| Table | Chain | Policy | Rules |');
      lines.push('| --- | --- | --- | ---: |');
      for (const ch of p.chains) {
        lines.push(`| \`${ch.table}\` | \`${ch.name}\` | **${ch.policy}** | ${ch.ruleCount} |`);
      }
      lines.push('');
    }
    if (p.findings.length) {
      lines.push('### Security & Reachability Findings');
      lines.push('');
      lines.push('| Severity | Rule | Line | Scope | Message |');
      lines.push('| --- | --- | ---: | --- | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.section}\` | ${f.message} |`);
      }
      lines.push('');
    } else {
      lines.push('No security or reachability findings.');
      lines.push('');
    }
  }
  return lines.join('\n');
}

function ruleSig(r) {
  return `${r.table}/${r.chain} ${r.protocol} ${r.src} -> ${r.dst} dport=${r.dport || '*'} state=${r.state || '-'} => ${r.target}`;
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    `# Firewall Rules Diff: ${leftName} vs ${rightName}`,
    '',
    'Generated locally (offline).',
    '',
    '## Summary',
    '',
    '| Metric | Baseline | Target | Delta |',
    '| --- | ---: | ---: | ---: |',
    `| Rules | ${left.stats.ruleCount} | ${right.stats.ruleCount} | ${right.stats.ruleCount - left.stats.ruleCount} |`,
    `| Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} | ${right.stats.findingErrors - left.stats.findingErrors} |`,
    `| Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} | ${right.stats.findingWarnings - left.stats.findingWarnings} |`,
    `| Sensitive 0.0.0.0/0 Ports | ${left.stats.exposedSensitiveCount} | ${right.stats.exposedSensitiveCount} | ${right.stats.exposedSensitiveCount - left.stats.exposedSensitiveCount} |`,
    '',
  ];

  // Chain policy changes
  const leftChains = new Map(left.chains.map((c) => [`${c.table}/${c.name}`, c.policy]));
  const rightChains = new Map(right.chains.map((c) => [`${c.table}/${c.name}`, c.policy]));
  const policyDiffs = [];
  for (const key of new Set([...leftChains.keys(), ...rightChains.keys()])) {
    const a = leftChains.get(key) || '(missing)';
    const b = rightChains.get(key) || '(missing)';
    if (a !== b) policyDiffs.push({ key, a, b });
  }
  lines.push('## Chain Policy Changes');
  lines.push('');
  if (policyDiffs.length) {
    lines.push('| Chain | Baseline | Target |');
    lines.push('| --- | --- | --- |');
    for (const d of policyDiffs) lines.push(`| \`${d.key}\` | ${d.a} | ${d.b} |`);
  } else {
    lines.push('No chain policy changes.');
  }
  lines.push('');

  const leftSet = new Set(left.rows.map(ruleSig));
  const rightSet = new Set(right.rows.map(ruleSig));
  const added = right.rows.filter((r) => !leftSet.has(ruleSig(r)));
  const removed = left.rows.filter((r) => !rightSet.has(ruleSig(r)));

  lines.push(`## Added Rules (${added.length})`);
  lines.push('');
  if (added.length) {
    for (const r of added) lines.push(`- Line ${r.line}: \`${ruleSig(r)}\``);
  } else {
    lines.push('None.');
  }
  lines.push('');

  lines.push(`## Removed Rules (${removed.length})`);
  lines.push('');
  if (removed.length) {
    for (const r of removed) lines.push(`- Line ${r.line}: \`${ruleSig(r)}\``);
  } else {
    lines.push('None.');
  }
  lines.push('');

  return lines.join('\n');
}

function buildPolicyCsv(parsed) {
  const header = 'line,family,table,chain,action,target,protocol,src,dst,dport,sport,in_iface,out_iface,state,shadowed_by,unreachable_after,comment';
  const rows = parsed.rows.map((r) => [
    r.line, r.family, r.table, r.chain, r.action, r.target, r.protocol,
    r.src, r.dst, r.dport, r.sport, r.inIface, r.outIface, r.state,
    r.shadowedBy || '', r.unreachableAfter || '', r.comment,
  ].map(csvCell).join(','));
  return [header, ...rows].join('\n') + '\n';
}

function buildPolicySummaryMarkdown(parsed, fileName) {
  return buildAuditMarkdown([{ fileName, parsed }]);
}

module.exports = {
  parseFirewall,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildPolicyCsv,
  buildPolicySummaryMarkdown,
  SENSITIVE_PORTS,
};
