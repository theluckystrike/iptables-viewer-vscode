'use strict';
module.exports = {
  prefix: 'zovoIptables',
  triesKey: 'zovoIptables.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditFirewall', title: 'Audit firewall policy and exposure', command: 'zovoIptables.auditFirewall' },
    { id: 'diffRules', title: 'Compare two firewall rule files', command: 'zovoIptables.diffRules' },
    { id: 'exportPolicyCsv', title: 'Export policy CSV and inventory', command: 'zovoIptables.exportPolicyCsv' },
  ],
};
