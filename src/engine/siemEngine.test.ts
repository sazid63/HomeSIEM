import test from 'node:test';
import assert from 'node:assert/strict';
import {
  acknowledgeEvent,
  addMonitoredDevice,
  applyHardeningFix,
  applyHostScanResult,
  blockIndicator,
  computePosture,
  createInitialState,
  ingestExternalLog,
  ingestSecurityEvent,
  mitigateAllOpenEvents,
  mitigateEventManually,
  revertResponseAction,
  setDeviceTrust,
  togglePlaybookSetting,
  triggerAttackScenario,
} from './siemEngine.ts';
import {
  assessPortRisks,
  computeMitreCoverage,
  evaluateHardeningAudit,
  generateFirewallExport,
  generateHardeningMarkdownReport,
} from './hardening.ts';
import { correlateIoc, detectIndicatorType } from './threatIntel.ts';
import { executeTerminalCommand } from './terminalParser.ts';

test('initial state starts in WATCH due to review IoT device and open medium event', () => {
  const state = createInitialState();
  assert.equal(state.posture, 'WATCH');
  assert.equal(state.sensors.length, 5);
  assert.ok(state.events.length >= 6);
});

test('trusting review devices and acknowledging open events transitions posture to SECURE', () => {
  let state = createInitialState();
  for (const dev of state.devices) {
    if (dev.trust === 'review') {
      state = setDeviceTrust(state, dev.id, 'trusted');
    }
  }
  for (const evt of state.events) {
    if (evt.status === 'open') {
      state = acknowledgeEvent(state, evt.id);
    }
  }
  assert.equal(state.posture, 'SECURE');
});

test('autonomous SSH brute-force playbook blocks attacker IP and mitigates alert', () => {
  const initial = createInitialState();
  const next = triggerAttackScenario(initial, 'ssh_bruteforce', '2026-12-17T18:40:00Z');

  assert.equal(next.events[0].status, 'mitigated');
  assert.equal(next.events[0].playbookTriggered, 'Auto-Block Brute Force Sources');
  assert.ok(
    next.blockedIndicators.some((b) => b.indicator === '185.220.101.42'),
    'expected 185.220.101.42 to be auto-blocked',
  );
  assert.equal(next.responseLog[0].actionType, 'BLOCK_IP');
  assert.equal(next.responseLog[0].automated, true);
});

test('approval-required playbook leaves event open until autonomous mode is enabled', () => {
  let state = createInitialState();
  // pb-iot-quarantine defaults to autonomous: false
  state = triggerAttackScenario(state, 'rogue_iot_scan', '2026-12-17T18:41:00Z');
  assert.equal(state.events[0].status, 'open');

  // Enable autonomous mode and re-trigger
  state = togglePlaybookSetting(state, 'pb-iot-quarantine', 'autonomous');
  state = triggerAttackScenario(state, 'rogue_iot_scan', '2026-12-17T18:42:00Z');
  assert.equal(state.events[0].status, 'mitigated');
  const iot = state.devices.find((d) => d.id === 'dev-iot');
  assert.equal(iot?.trust, 'quarantined');
});

test('manual mitigation and rollback revert response action cleanly', () => {
  let state = createInitialState();
  state = togglePlaybookSetting(state, 'pb-ssh-block', 'autonomous');
  state = ingestSecurityEvent(state, {
    severity: 'critical',
    rule: 'Critical SSH intrusion attempt',
    category: 'Credential Brute Force',
    mitreId: 'T1110',
    sourceIp: '203.0.113.77',
    targetDeviceId: 'dev-pve',
    protocol: 'SSH',
    port: 22,
    detail: 'Test intrusion event',
    nowIso: '2026-12-17T18:43:00Z',
  });
  assert.equal(state.posture, 'ALERT');

  const eventId = state.events[0].id;
  state = mitigateEventManually(state, eventId, '2026-12-17T18:43:10Z');
  assert.equal(state.events[0].status, 'mitigated');
  assert.ok(state.blockedIndicators.some((b) => b.indicator === '203.0.113.77'));

  const actionId = state.responseLog[0].id;
  state = revertResponseAction(state, actionId, '2026-12-17T18:43:20Z');
  assert.ok(!state.blockedIndicators.some((b) => b.indicator === '203.0.113.77'));
});

test('threat intel IOC correlation detects IP, domain, CVE, and private ranges', () => {
  const state = createInitialState();
  assert.equal(detectIndicatorType('185.220.101.42'), 'ip');
  assert.equal(detectIndicatorType('c2-update.telemetry-cdn.xyz'), 'domain');
  assert.equal(detectIndicatorType('CVE-2024-3094'), 'cve');

  const hit = correlateIoc(
    '185.220.101.42',
    state.threatFeed,
    state.blockedIndicators,
    state.events,
  );
  assert.equal(hit.matched, true);
  assert.equal(hit.verdict, 'malicious');
  assert.ok(hit.riskScore >= 90);

  const local = correlateIoc(
    '192.168.1.54',
    state.threatFeed,
    state.blockedIndicators,
    state.events,
  );
  assert.equal(local.verdict, 'clean');
  assert.equal(local.matched, false);
});

test('terminal parser produces safe mutations for block, lookup, and simulate', () => {
  const state = createInitialState();
  const blockRes = executeTerminalCommand('block 185.220.101.42', state);
  assert.deepEqual(blockRes.mutation, {
    kind: 'block',
    indicator: '185.220.101.42',
    indicatorKind: 'ip',
  });

  const invalidBlock = executeTerminalCommand('block not_an_ip', state);
  assert.deepEqual(invalidBlock.mutation, { kind: 'none' });
  assert.equal(invalidBlock.lines[0].tone, 'error');

  const simRes = executeTerminalCommand('simulate dns', state);
  assert.deepEqual(simRes.mutation, { kind: 'simulate', scenario: 'dns_c2_beacon' });

  const afterBlock = blockIndicator(state, '185.220.101.42', 'ip', 'CLI block');
  assert.ok(afterBlock.blockedIndicators.some((b) => b.indicator === '185.220.101.42'));
  assert.equal(
    computePosture(afterBlock.events, afterBlock.devices, afterBlock.sensors),
    afterBlock.posture,
  );
});

test('hardening audit detects gaps and one-click fixes raise score to 100%', () => {
  let state = createInitialState();
  const initialAudit = evaluateHardeningAudit(state);
  assert.ok(initialAudit.score < 100);
  assert.ok(initialAudit.findings.some((f) => !f.passed));

  for (const finding of initialAudit.findings) {
    if (!finding.passed) {
      state = applyHardeningFix(state, finding.id, '2026-12-17T18:50:00Z');
    }
  }

  const finalAudit = evaluateHardeningAudit(state);
  assert.equal(finalAudit.score, 100);
  assert.equal(finalAudit.passedCount, finalAudit.totalChecks);
});

test('firewall export generates valid rules for OPNsense, nftables, Pi-hole, and Windows', () => {
  let state = createInitialState();
  state = blockIndicator(state, 'c2-update.telemetry-cdn.xyz', 'domain', 'DNS sinkhole test');
  state = setDeviceTrust(state, 'dev-iot', 'quarantined');

  const opnsense = generateFirewallExport(state, 'opnsense');
  assert.ok(opnsense.includes('pfctl -t homesiem_block -T add 45.155.205.93'));
  assert.ok(opnsense.includes('block drop quick from 192.168.1.148 to any'));

  const nftables = generateFirewallExport(state, 'nftables');
  assert.ok(nftables.includes('table inet homesiem'));
  assert.ok(nftables.includes('ip saddr 192.168.1.148 drop'));

  const pihole = generateFirewallExport(state, 'pihole');
  assert.ok(pihole.includes('address=/c2-update.telemetry-cdn.xyz/0.0.0.0'));

  const windows = generateFirewallExport(state, 'windows');
  assert.ok(windows.includes('New-NetFirewallRule'));
});

test('addMonitoredDevice validates IPv4 and rejects duplicates', () => {
  const state = createInitialState();
  const added = addMonitoredDevice(state, {
    alias: 'Backup NAS',
    hostname: 'backup-nas.home.arpa',
    ip: '192.168.1.88',
    mac: 'aa:bb:cc:dd:ee:01',
    zone: 'LAN',
    os: 'TrueNAS SCALE',
    vendor: 'iXsystems',
    openPorts: [443, 2049],
  });
  assert.equal(added.devices.length, state.devices.length + 1);

  assert.throws(() =>
    addMonitoredDevice(added, {
      alias: 'Duplicate',
      hostname: 'dup.home.arpa',
      ip: '192.168.1.88',
      mac: 'aa:bb:cc:dd:ee:02',
      zone: 'LAN',
      os: 'Linux',
      vendor: 'Generic',
      openPorts: [],
    }),
  );
});

test('ingestExternalLog ingests collector events and triggers autonomous defense', () => {
  const state = createInitialState();
  const next = ingestExternalLog(state, {
    source: 'sshd-auth',
    severity: 'high',
    category: 'Credential Brute Force',
    rule: 'SSH brute-force from collector on Proxmox',
    mitreId: 'T1110.001',
    sourceIp: '198.51.100.77',
    targetAlias: 'Proxmox Node 01',
    protocol: 'SSH',
    port: 22,
  });
  assert.equal(next.events[0].status, 'mitigated');
  assert.ok(next.blockedIndicators.some((b) => b.indicator === '198.51.100.77'));

  const coverage = computeMitreCoverage(next);
  assert.equal(coverage.length, 6);
  assert.ok(coverage.every((t) => t.coveredByPlaybook));
});

test('assessPortRisks and applyHostScanResult flag risky ports and raise alerts', () => {
  const portEval = assessPortRisks([22, 23, 445]);
  assert.equal(portEval.ports.length, 3);
  assert.ok(portEval.riskScore >= 70);
  assert.ok(portEval.summary.includes('23/Telnet'));

  const state = createInitialState();
  const updated = applyHostScanResult(state, '192.168.1.20', [22, 23, 8006], '2026-12-17T19:01:00Z');
  const pve = updated.devices.find((d) => d.ip === '192.168.1.20');
  assert.ok(pve?.openPorts.includes(23));
  assert.ok(updated.events[0].rule.includes('Telnet'));
});

test('mitigateAllOpenEvents and generateHardeningMarkdownReport clear backlog and format audit', () => {
  const state = createInitialState();
  const cleared = mitigateAllOpenEvents(state, '2026-12-17T19:02:00Z');
  assert.equal(cleared.events.filter((e) => e.status === 'open').length, 0);

  const md = generateHardeningMarkdownReport(cleared);
  assert.ok(md.includes('# HomeSIEM Network Security & Hardening Audit'));
  assert.ok(md.includes('## Hardening Checks'));
  assert.ok(md.includes('## MITRE ATT&CK Coverage'));
});

