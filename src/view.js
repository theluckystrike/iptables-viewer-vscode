'use strict';
// View model for iptables & nftables Viewer: pagination, port/CIDR/protocol/target filtering, chains and findings.

class FirewallViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', kind: '' };
    this.filtered = parsed.rows.slice();
  }

  summary() {
    const p = this.parsed;
    const s = p.stats;
    return {
      name: this.name,
      fileSize: this.fileSize,
      title: p.title,
      format: p.format,
      totalLines: p.totalLines,
      tableCount: s.tableCount,
      chainCount: s.chainCount,
      ruleCount: s.ruleCount,
      acceptCount: s.acceptCount,
      dropCount: s.dropCount,
      natCount: s.natCount,
      shadowedCount: s.shadowedCount,
      exposedCount: s.exposedCount,
      exposedSensitiveCount: s.exposedSensitiveCount,
      findingErrors: s.findingErrors,
      findingWarnings: s.findingWarnings,
      tables: p.tables,
      chains: p.chains,
      exposedPorts: p.exposedPorts,
      findings: p.findings,
    };
  }

  totalCount() {
    return this.parsed.rows.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const kind = f && typeof f.kind === 'string' ? f.kind.trim() : '';
    this.filter = { text, kind };
    this.filtered = this.parsed.rows.filter((r) => {
      if (kind === 'accept' && r.action !== 'ACCEPT') return false;
      if (kind === 'drop' && r.action !== 'DROP' && r.action !== 'REJECT') return false;
      if (kind === 'nat' && !/^(MASQUERADE|SNAT|DNAT|REDIRECT)$/.test(r.action) && r.table !== 'nat') return false;
      if (kind === 'shadowed' && !r.shadowedBy && !r.unreachableAfter) return false;
      if (kind === 'exposed' && !r.isExposed) return false;
      if (text) {
        const hay = `${r.table} ${r.chain} ${r.protocol} ${r.src} ${r.dst} ${r.dport} ${r.sport} ${r.target} ${r.state} ${r.comment} ${r.raw}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((r) => ({
      index: r.index,
      line: r.line,
      table: r.table,
      chain: r.chain,
      protocol: r.protocol,
      src: r.src,
      dst: r.dst,
      dport: r.dport,
      target: r.target,
      action: r.action,
      state: r.state,
      comment: r.comment,
      shadowedBy: r.shadowedBy,
      unreachableAfter: r.unreachableAfter,
      isExposed: r.isExposed,
      exposedLabel: r.exposedLabel,
      errorCount: r.errorCount,
      warningCount: r.warningCount,
    }));
  }

  detail(index) {
    const r = this.parsed.rows.find((x) => x.index === index) || this.parsed.rows[0] || null;
    if (!r) return null;
    return {
      index: r.index,
      line: r.line,
      table: r.table,
      family: r.family,
      chain: r.chain,
      target: r.target,
      action: r.action,
      shadowedBy: r.shadowedBy,
      unreachableAfter: r.unreachableAfter,
      isExposed: r.isExposed,
      exposedLabel: r.exposedLabel,
      raw: r.raw,
      findings: r.findings,
      attrs: r.attrs,
    };
  }
}

module.exports = { FirewallViewModel };
