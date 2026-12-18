import type {
  FirewallPlatform,
  HardeningAuditReport,
  HardeningFinding,
  SiemSnapshot,
} from '../types/siem.ts';
import { detectIndicatorType } from './threatIntel.ts';

export function evaluateHardeningAudit(state: SiemSnapshot): HardeningAuditReport {
  const findings: HardeningFinding[] = [];

  // 1. Unrecognized devices awaiting classification
  const reviewDevices = state.devices.filter((d) => d.trust === 'review');
  findings.push({
    id: 'chk-review-devices',
    title: 'Classify or isolate unrecognized LAN/DMZ devices',
    severity: 'high',
    category: 'Device Trust',
    passed: reviewDevices.length === 0,
    detail:
      reviewDevices.length === 0
        ? 'All discovered endpoints have an explicit trusted or quarantined policy.'
        : `${reviewDevices.length} unrecognized device (${reviewDevices[0].alias} · ${reviewDevices[0].ip}) is not yet isolated or verified.`,
    remediationType: reviewDevices.length > 0 ? 'quarantine_device' : 'none',
    actionLabel: reviewDevices.length > 0 ? `Quarantine ${reviewDevices[0].alias}` : undefined,
    targetId: reviewDevices[0]?.id,
  });

  // 2. Risky legacy Telnet/FTP exposure on non-quarantined devices
  const riskyPortsDevices = state.devices.filter(
    (d) =>
      d.trust !== 'quarantined' &&
      (d.openPorts.includes(23) || d.openPorts.includes(21)),
  );
  findings.push({
    id: 'chk-legacy-ports',
    title: 'Eliminate cleartext Telnet (23) / FTP (21) exposure',
    severity: 'critical',
    category: 'Attack Surface',
    passed: riskyPortsDevices.length === 0,
    detail:
      riskyPortsDevices.length === 0
        ? 'No active non-quarantined hosts advertise Telnet or FTP ports.'
        : `${riskyPortsDevices[0].alias} (${riskyPortsDevices[0].ip}) exposes insecure cleartext port(s): ${riskyPortsDevices[0].openPorts.filter((p) => p === 23 || p === 21).join(', ')}.`,
    remediationType: riskyPortsDevices.length > 0 ? 'quarantine_device' : 'none',
    actionLabel:
      riskyPortsDevices.length > 0 ? `Isolate ${riskyPortsDevices[0].alias}` : undefined,
    targetId: riskyPortsDevices[0]?.id,
  });

  // 3. Autonomous lateral scanner containment
  const lateralPb = state.playbooks.find((p) => p.id === 'pb-iot-quarantine');
  const lateralAuto = Boolean(lateralPb && lateralPb.enabled && lateralPb.autonomous);
  findings.push({
    id: 'chk-lateral-playbook',
    title: 'Enable autonomous lateral port-scan isolation',
    severity: 'medium',
    category: 'Automated Defense',
    passed: lateralAuto,
    detail: lateralAuto
      ? 'Lateral port sweeps automatically trigger VLAN 99 isolation.'
      : 'Lateral scanner playbook is set to manual approval; rogue devices can probe LAN hosts before containment.',
    remediationType: lateralAuto ? 'none' : 'enable_autonomous',
    actionLabel: lateralAuto ? undefined : 'Enable Autonomous Mode',
    targetId: 'pb-iot-quarantine',
  });

  // 4. High-confidence Threat Intel feed enforcement
  const unblockedHighIocs = state.threatFeed.filter(
    (t) =>
      (t.type === 'ip' || t.type === 'domain') &&
      (t.severity === 'critical' || t.severity === 'high') &&
      !t.blocked,
  );
  findings.push({
    id: 'chk-threat-feed-blocks',
    title: 'Enforce all critical/high Threat Intel indicators at Gateway',
    severity: 'high',
    category: 'Perimeter Blocklist',
    passed: unblockedHighIocs.length === 0,
    detail:
      unblockedHighIocs.length === 0
        ? 'All active critical and high-confidence IP/domain IOCs are enforced on Gateway/Pi-hole.'
        : `${unblockedHighIocs.length} high-confidence IOC(s) (${unblockedHighIocs.map((i) => i.indicator).slice(0, 2).join(', ')}) are not yet blocked.`,
    remediationType: unblockedHighIocs.length > 0 ? 'block_iocs' : 'none',
    actionLabel:
      unblockedHighIocs.length > 0 ? `Block ${unblockedHighIocs.length} IOCs` : undefined,
  });

  // 5. Open incident backlog
  const openCount = state.events.filter((e) => e.status === 'open').length;
  findings.push({
    id: 'chk-open-incidents',
    title: 'Resolve or acknowledge open security alerts',
    severity: 'medium',
    category: 'SOC Triage',
    passed: openCount === 0,
    detail:
      openCount === 0
        ? 'Zero unreviewed security alerts remain open.'
        : `${openCount} open alert(s) awaiting operator acknowledgment or mitigation.`,
    remediationType: openCount > 0 ? 'ack_open_events' : 'none',
    actionLabel: openCount > 0 ? 'Mitigate Open Alerts' : undefined,
  });

  // 6. Sensor pipeline health
  const allSensorsLive = state.sensors.every((s) => s.status === 'running');
  findings.push({
    id: 'chk-sensors-live',
    title: 'Maintain full perimeter & endpoint sensor coverage',
    severity: 'high',
    category: 'Telemetry',
    passed: allSensorsLive,
    detail: allSensorsLive
      ? `All ${state.sensors.length} telemetry collectors (Sysmon64, WinDefend, Tailscale, npcap, Suricata) are online.`
      : 'One or more telemetry collectors are degraded or offline.',
    remediationType: 'none',
  });

  const passedCount = findings.filter((f) => f.passed).length;
  const score = Math.round((passedCount / findings.length) * 100);

  return {
    score,
    passedCount,
    totalChecks: findings.length,
    findings,
  };
}

export function generateFirewallExport(
  state: SiemSnapshot,
  platform: FirewallPlatform,
): string {
  const safeIps = state.blockedIndicators
    .filter((b) => detectIndicatorType(b.indicator) === 'ip')
    .map((b) => b.indicator);

  const safeDomains = state.blockedIndicators
    .filter((b) => detectIndicatorType(b.indicator) === 'domain')
    .map((b) => b.indicator);

  const quarantined = state.devices.filter((d) => d.trust === 'quarantined');

  switch (platform) {
    case 'opnsense': {
      const lines = [
        '# HomeSIEM -> OPNsense / pfSense Packet Filter Ruleset',
        `# Generated: ${state.lastUpdated} | Active Blocks: ${safeIps.length} IPs, ${quarantined.length} Quarantined Hosts`,
        '',
        '# 1. Populate pf table <homesiem_block>',
        ...(safeIps.length > 0
          ? safeIps.map((ip) => `pfctl -t homesiem_block -T add ${ip}`)
          : ['# (No blocked IPv4 addresses yet)']),
        '',
        '# 2. Drop all traffic to/from <homesiem_block> in /etc/pf.conf',
        'table <homesiem_block> persist',
        'block drop quick from <homesiem_block> to any',
        'block drop quick from any to <homesiem_block>',
        '',
        '# 3. Isolate Quarantined LAN/DMZ Devices',
        ...(quarantined.length > 0
          ? quarantined.map(
              (d) =>
                `# ${d.alias} (${d.mac})\nblock drop quick from ${d.ip} to any`,
            )
          : ['# (No quarantined internal hosts)']),
      ];
      return lines.join('\n');
    }

    case 'nftables': {
      const ipSet = safeIps.length > 0 ? safeIps.join(', ') : '';
      const lines = [
        '#!/usr/sbin/nft -f',
        '# HomeSIEM -> Linux nftables Home Gateway Policy',
        `# Generated: ${state.lastUpdated}`,
        '',
        'table inet homesiem {',
        '  set blocklist_v4 {',
        '    type ipv4_addr;',
        '    flags interval;',
        ...(ipSet ? [`    elements = { ${ipSet} }`] : []),
        '  }',
        '',
        '  chain forward {',
        '    type filter hook forward priority -10; policy accept;',
        '    ip saddr @blocklist_v4 drop',
        '    ip daddr @blocklist_v4 drop',
        ...quarantined.map(
          (d) => `    ip saddr ${d.ip} drop # Quarantined: ${d.alias}`,
        ),
        '  }',
        '}',
      ];
      return lines.join('\n');
    }

    case 'pihole': {
      const lines = [
        '# HomeSIEM -> Pi-hole / dnsmasq C2 Sinkhole Config',
        '# Save to /etc/dnsmasq.d/99-homesiem-sinkhole.conf and run `pihole restartdns`',
        `# Generated: ${state.lastUpdated}`,
        '',
        ...(safeDomains.length > 0
          ? safeDomains.flatMap((dom) => [
              `address=/${dom}/0.0.0.0`,
              `address=/${dom}/::`,
            ])
          : ['# (No sinkholed domains yet — block a C2 domain in Threat Intel to populate)']),
      ];
      return lines.join('\n');
    }

    case 'windows': {
      const lines = [
        '# HomeSIEM -> Windows Defender Firewall PowerShell Policy',
        `# Generated: ${state.lastUpdated}`,
        '',
        ...(safeIps.length > 0
          ? [
              `New-NetFirewallRule -DisplayName "HomeSIEM Blocklist Outbound" -Direction Outbound -Action Block -RemoteAddress @(${safeIps.map((ip) => `"${ip}"`).join(', ')})`,
              `New-NetFirewallRule -DisplayName "HomeSIEM Blocklist Inbound" -Direction Inbound -Action Block -RemoteAddress @(${safeIps.map((ip) => `"${ip}"`).join(', ')})`,
            ]
          : ['# (No blocked IPv4 addresses yet)']),
      ];
      return lines.join('\n');
    }
  }
}

export interface MitreTacticCoverage {
  tacticId: string;
  name: string;
  techniques: string[];
  coveredByPlaybook: boolean;
  detectedCount: number;
}

export function computeMitreCoverage(state: SiemSnapshot): MitreTacticCoverage[] {
  const tacticDefs = [
    {
      tacticId: 'TA0006',
      name: 'Credential Access',
      techniques: ['T1110', 'T1110.001'],
      playbookIds: ['pb-ssh-block'],
    },
    {
      tacticId: 'TA0011',
      name: 'Command & Control',
      techniques: ['T1071.001', 'T1071.004', 'T1568'],
      playbookIds: ['pb-dns-sinkhole'],
    },
    {
      tacticId: 'TA0007',
      name: 'Discovery',
      techniques: ['T1046', 'T1018'],
      playbookIds: ['pb-iot-quarantine'],
    },
    {
      tacticId: 'TA0008',
      name: 'Lateral Movement',
      techniques: ['T1021.002'],
      playbookIds: ['pb-smb-lock'],
    },
    {
      tacticId: 'TA0010',
      name: 'Exfiltration',
      techniques: ['T1041'],
      playbookIds: ['pb-ssh-block'],
    },
    {
      tacticId: 'TA0040',
      name: 'Impact',
      techniques: ['T1486'],
      playbookIds: ['pb-smb-lock'],
    },
  ];

  return tacticDefs.map((tactic) => {
    const coveredByPlaybook = tactic.playbookIds.some((pbId) => {
      const pb = state.playbooks.find((p) => p.id === pbId);
      return Boolean(pb && pb.enabled);
    });
    const detectedCount = state.events.filter((e) =>
      tactic.techniques.some((tech) => e.mitreId.startsWith(tech)),
    ).length;

    return {
      tacticId: tactic.tacticId,
      name: tactic.name,
      techniques: tactic.techniques,
      coveredByPlaybook,
      detectedCount,
    };
  });
}

export const HOME_PORT_CATALOG: ReadonlyArray<{
  port: number;
  service: string;
  risk: 'critical' | 'high' | 'medium' | 'low' | 'info';
  note: string;
}> = [
  { port: 21, service: 'FTP', risk: 'high', note: 'Cleartext file transfer; disable or switch to SFTP.' },
  { port: 22, service: 'SSH', risk: 'low', note: 'Ensure key-only auth and disable root password login.' },
  { port: 23, service: 'Telnet', risk: 'critical', note: 'Unencrypted remote shell; disable immediately.' },
  { port: 53, service: 'DNS', risk: 'info', note: 'Restrict recursion to LAN subnets only.' },
  { port: 80, service: 'HTTP', risk: 'medium', note: 'Unencrypted web admin; prefer HTTPS or local-only binding.' },
  { port: 443, service: 'HTTPS', risk: 'info', note: 'Encrypted TLS service.' },
  { port: 445, service: 'SMB', risk: 'high', note: 'Common ransomware lateral movement target; firewall to trusted LAN.' },
  { port: 554, service: 'RTSP', risk: 'medium', note: 'Camera media stream; isolate IoT cameras onto dedicated VLAN.' },
  { port: 3389, service: 'RDP', risk: 'high', note: 'Remote Desktop; never expose externally, gate behind Tailscale VPN.' },
  { port: 5900, service: 'VNC', risk: 'high', note: 'Remote screen sharing; tunnel over SSH or VPN.' },
  { port: 8006, service: 'Proxmox UI', risk: 'low', note: 'Hypervisor control plane; restrict to management VLAN.' },
  { port: 8080, service: 'HTTP-Alt', risk: 'medium', note: 'Alternate web console; verify authentication is enabled.' },
];

export function assessPortRisks(openPorts: number[]): {
  ports: Array<{
    port: number;
    service: string;
    risk: 'critical' | 'high' | 'medium' | 'low' | 'info';
    note: string;
  }>;
  riskScore: number;
  summary: string;
} {
  const uniquePorts = Array.from(new Set(openPorts)).sort((a, b) => a - b);
  const assessed = uniquePorts.map((port) => {
    const match = HOME_PORT_CATALOG.find((c) => c.port === port);
    if (match) return match;
    return {
      port,
      service: `TCP/${port}`,
      risk: 'low' as const,
      note: 'Verify this listening service is intentional and patched.',
    };
  });

  let score = 5;
  for (const item of assessed) {
    if (item.risk === 'critical') score += 45;
    else if (item.risk === 'high') score += 25;
    else if (item.risk === 'medium') score += 12;
    else if (item.risk === 'low') score += 5;
    else score += 2;
  }
  const riskScore = Math.min(100, score);

  const criticalOrHigh = assessed.filter(
    (p) => p.risk === 'critical' || p.risk === 'high',
  );
  const summary =
    assessed.length === 0
      ? 'No open TCP ports responded in the scanned home-network profile.'
      : criticalOrHigh.length > 0
        ? `${assessed.length} open port(s) found, including high-risk service(s): ${criticalOrHigh.map((p) => `${p.port}/${p.service}`).join(', ')}.`
        : `${assessed.length} open port(s) detected with nominal service exposure.`;

  return { ports: assessed, riskScore, summary };
}

export function generateHardeningMarkdownReport(state: SiemSnapshot): string {
  const audit = evaluateHardeningAudit(state);
  const mitre = computeMitreCoverage(state);

  const lines: string[] = [
    '# HomeSIEM Network Security & Hardening Audit',
    '',
    `- **Generated**: ${state.lastUpdated}`,
    `- **Security Posture**: ${state.posture}`,
    `- **Hardening Baseline Score**: ${audit.score}% (${audit.passedCount}/${audit.totalChecks} checks passing)`,
    `- **Active Gateway Blocks**: ${state.blockedIndicators.length}`,
    `- **Monitored Endpoints**: ${state.devices.length}`,
    '',
    '## Hardening Checks',
    ...audit.findings.map(
      (f) =>
        `- [${f.passed ? 'x' : ' '}] **${f.title}** (${f.severity.toUpperCase()} · ${f.category}) — ${f.detail}`,
    ),
    '',
    '## Monitored Asset Posture',
    '| Alias | IP Address | Zone | Trust | Risk | Open Ports |',
    '| --- | --- | --- | --- | --- | --- |',
    ...state.devices.map(
      (d) =>
        `| ${d.alias} | ${d.ip} | ${d.zone} | ${d.trust.toUpperCase()} | ${d.riskScore} | ${d.openPorts.join(', ') || 'None'} |`,
    ),
    '',
    '## MITRE ATT&CK Coverage',
    ...mitre.map(
      (m) =>
        `- **${m.tacticId} ${m.name}**: ${m.coveredByPlaybook ? 'Protected' : 'Monitor Only'} (${m.detectedCount} detections)`,
    ),
  ];

  return lines.join('\n');
}
