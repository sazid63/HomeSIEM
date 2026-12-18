import type {
  AddDeviceInput,
  AttackScenarioId,
  BlockedEntry,
  DeviceTrust,
  ExternalLogIngestInput,
  HostHealth,
  NetworkDevice,
  PacketFlow,
  PlaybookRule,
  PostureLevel,
  Protocol,
  ResponseActionLog,
  SecurityEvent,
  SensorState,
  Severity,
  SiemSnapshot,
  ThreatIndicator,
} from '../types/siem.ts';
import { createInitialThreatFeed, detectIndicatorType, isPrivateOrReservedIp } from './threatIntel.ts';
import { assessPortRisks, evaluateHardeningAudit } from './hardening.ts';

function formatClock(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '00:00';
  return date.toISOString().slice(11, 16);
}

export function computePosture(
  events: SecurityEvent[],
  devices: NetworkDevice[],
  sensors: SensorState[],
): PostureLevel {
  const openEvents = events.filter((e) => e.status === 'open');
  const openCritical = openEvents.filter((e) => e.severity === 'critical').length;
  const openHigh = openEvents.filter((e) => e.severity === 'high').length;
  const offlineSensors = sensors.filter((s) => s.status === 'offline').length;
  const degradedSensors = sensors.filter((s) => s.status === 'degraded').length;
  const reviewDevices = devices.filter((d) => d.trust === 'review').length;

  if (openCritical > 0 || openHigh >= 3 || offlineSensors >= 2) {
    return 'ALERT';
  }
  if (openHigh > 0 || reviewDevices > 0 || degradedSensors > 0 || offlineSensors > 0) {
    return 'WATCH';
  }
  return 'SECURE';
}

export function computeCounts(events: SecurityEvent[], history: number[]) {
  const critical = events.filter((e) => e.severity === 'critical').length;
  const high = events.filter((e) => e.severity === 'high').length;
  const medium = events.filter((e) => e.severity === 'medium').length;
  const low = events.filter((e) => e.severity === 'low').length;
  const open = events.filter((e) => e.status === 'open').length;
  const mitigated = events.filter((e) => e.status === 'mitigated').length;
  const acknowledged = events.filter((e) => e.status === 'acknowledged').length;
  const historySum = history.reduce((acc, v) => acc + v, 0);
  const total24h = Math.max(historySum, events.length);

  return {
    critical,
    high,
    medium,
    low,
    open,
    mitigated,
    acknowledged,
    total24h,
  };
}

function createInitialSensors(): SensorState[] {
  return [
    { name: 'Sysmon64', short: 'SYS', status: 'running', latencyMs: 4, eventsPerSec: 18 },
    { name: 'WinDefend', short: 'DEF', status: 'running', latencyMs: 7, eventsPerSec: 5 },
    { name: 'Tailscale', short: 'TS', status: 'running', latencyMs: 11, eventsPerSec: 9 },
    { name: 'npcap', short: 'NP', status: 'running', latencyMs: 2, eventsPerSec: 142 },
    { name: 'Suricata', short: 'SUR', status: 'running', latencyMs: 6, eventsPerSec: 34 },
  ];
}

function createInitialDevices(): NetworkDevice[] {
  return [
    {
      id: 'dev-gw',
      alias: 'OPNsense Gateway',
      hostname: 'gw-core.home.arpa',
      ip: '192.168.1.1',
      mac: '00:1b:21:bb:40:10',
      zone: 'CORE',
      vendor: 'Protectli Vault',
      os: 'FreeBSD 14 / OPNsense',
      trust: 'trusted',
      openPorts: [53, 443, 51820],
      alertCount: 2,
      riskScore: 14,
      rxKbps: 1420,
      txKbps: 890,
      lastSeen: '2026-12-17T18:32:40Z',
    },
    {
      id: 'dev-pve',
      alias: 'Proxmox Node 01',
      hostname: 'pve-rack.home.arpa',
      ip: '192.168.1.20',
      mac: 'b4:2e:99:11:a4:02',
      zone: 'VM',
      vendor: 'Supermicro',
      os: 'Debian 12 / Proxmox VE',
      trust: 'trusted',
      openPorts: [22, 8006, 9100],
      alertCount: 3,
      riskScore: 22,
      rxKbps: 640,
      txKbps: 510,
      lastSeen: '2026-12-17T18:32:44Z',
    },
    {
      id: 'dev-nas',
      alias: 'Synology Vault',
      hostname: 'nas-vault.home.arpa',
      ip: '192.168.1.40',
      mac: '00:11:32:9e:7c:18',
      zone: 'LAN',
      vendor: 'Synology Inc.',
      os: 'DSM 7.2 Linux',
      trust: 'trusted',
      openPorts: [445, 5001, 2049],
      alertCount: 1,
      riskScore: 18,
      rxKbps: 920,
      txKbps: 1180,
      lastSeen: '2026-12-17T18:32:42Z',
    },
    {
      id: 'dev-ws',
      alias: 'Workstation Alpha',
      hostname: 'ws-alpha.home.arpa',
      ip: '192.168.1.54',
      mac: '70:85:c2:44:1f:9b',
      zone: 'LAN',
      vendor: 'ASRock / AMD',
      os: 'Windows 11 Pro + Sysmon',
      trust: 'trusted',
      openPorts: [5985],
      alertCount: 2,
      riskScore: 19,
      rxKbps: 430,
      txKbps: 195,
      lastSeen: '2026-12-17T18:32:49Z',
    },
    {
      id: 'dev-pihole',
      alias: 'Pi-hole DNS Guard',
      hostname: 'dns-guard.home.arpa',
      ip: '192.168.1.10',
      mac: 'dc:a6:32:78:12:4c',
      zone: 'CORE',
      vendor: 'Raspberry Pi Foundation',
      os: 'Raspberry Pi OS Lite',
      trust: 'trusted',
      openPorts: [53, 80],
      alertCount: 1,
      riskScore: 10,
      rxKbps: 88,
      txKbps: 74,
      lastSeen: '2026-12-17T18:32:48Z',
    },
    {
      id: 'dev-ts',
      alias: 'Tailscale Exit Relay',
      hostname: 'ts-relay.ts.net',
      ip: '100.64.0.12',
      mac: '02:42:ac:11:00:08',
      zone: 'VM',
      vendor: 'WireGuard Mesh',
      os: 'Ubuntu 24.04 LTS',
      trust: 'trusted',
      openPorts: [41641],
      alertCount: 0,
      riskScore: 8,
      rxKbps: 310,
      txKbps: 295,
      lastSeen: '2026-12-17T18:32:47Z',
    },
    {
      id: 'dev-iot',
      alias: 'Unrecognized IoT Hub',
      hostname: 'esp32-cam-84f2.local',
      ip: '192.168.1.148',
      mac: 'a4:cf:12:84:f2:09',
      zone: 'DMZ',
      vendor: 'Espressif Systems',
      os: 'RTOS Firmware',
      trust: 'review',
      openPorts: [23, 80, 554],
      alertCount: 4,
      riskScore: 67,
      rxKbps: 245,
      txKbps: 480,
      lastSeen: '2026-12-17T18:32:45Z',
    },
    {
      id: 'dev-ext',
      alias: 'Upstream Edge WAN',
      hostname: 'wan-transit.isp.net',
      ip: '198.51.100.1',
      mac: 'fe:ed:be:ef:00:01',
      zone: 'NET',
      vendor: 'Transit Gateway',
      os: 'BGP Edge',
      trust: 'trusted',
      openPorts: [443],
      alertCount: 3,
      riskScore: 28,
      rxKbps: 1850,
      txKbps: 1120,
      lastSeen: '2026-12-17T18:32:50Z',
    },
  ];
}

function createInitialPlaybooks(): PlaybookRule[] {
  return [
    {
      id: 'pb-ssh-block',
      name: 'Auto-Block Brute Force Sources',
      description: 'Drops external IPs triggering repeated SSH/RDP authentication failures at the OPNsense perimeter.',
      triggerCondition: 'Category = Credential Brute Force & Severity >= High',
      actionLabel: 'Add Gateway Drop Rule',
      autonomous: true,
      enabled: true,
      triggerCount: 4,
      lastTriggered: '2026-12-17T18:22:00Z',
      mitreCoverage: ['T1110', 'T1110.001'],
    },
    {
      id: 'pb-dns-sinkhole',
      name: 'DNS Sinkhole C2 Beacons',
      description: 'Redirects suspicious high-entropy or threat-feed C2 domains to 0.0.0.0 inside Pi-hole DNS Guard.',
      triggerCondition: 'Protocol = DNS & (IOC Match or Entropy Anomaly)',
      actionLabel: 'Sinkhole Domain',
      autonomous: true,
      enabled: true,
      triggerCount: 2,
      lastTriggered: '2026-12-17T17:15:00Z',
      mitreCoverage: ['T1071.004', 'T1568'],
    },
    {
      id: 'pb-iot-quarantine',
      name: 'Quarantine Lateral Scanners',
      description: 'Isolates unrecognized or compromised LAN/DMZ devices performing internal port sweeps.',
      triggerCondition: 'Category = Lateral Discovery & Target != Trusted Core',
      actionLabel: 'Isolate Device VLAN',
      autonomous: false,
      enabled: true,
      triggerCount: 1,
      lastTriggered: '2026-12-17T16:40:00Z',
      mitreCoverage: ['T1046', 'T1018'],
    },
    {
      id: 'pb-smb-lock',
      name: 'SMB Ransomware Containment',
      description: 'Blocks lateral SMB/445 bursts targeting Synology Vault or Proxmox storage volumes.',
      triggerCondition: 'Port = 445 & Severity = Critical',
      actionLabel: 'Sever SMB Session',
      autonomous: true,
      enabled: true,
      triggerCount: 1,
      lastTriggered: '2026-12-17T15:08:00Z',
      mitreCoverage: ['T1021.002', 'T1486'],
    },
  ];
}

function createInitialEvents(): SecurityEvent[] {
  return [
    {
      id: 'evt-1006',
      timestamp: '2026-12-17T18:22:14Z',
      clock: '18:22',
      severity: 'high',
      status: 'mitigated',
      rule: 'Repeated SSH password failures (18 attempts / 30s)',
      category: 'Credential Brute Force',
      mitreId: 'T1110.001',
      sourceIp: '45.155.205.93',
      targetDeviceId: 'dev-pve',
      targetAlias: 'Proxmox Node 01',
      protocol: 'SSH',
      port: 22,
      detail: 'Suricata + sshd detected 18 invalid key/password attempts from 45.155.205.93 (AbuseIPDB 96%).',
      iocMatch: '45.155.205.93',
      playbookTriggered: 'Auto-Block Brute Force Sources',
    },
    {
      id: 'evt-1005',
      timestamp: '2026-12-17T18:14:09Z',
      clock: '18:14',
      severity: 'medium',
      status: 'open',
      rule: 'Unrecognized IoT outbound RTSP/HTTP probe',
      category: 'Anomalous Egress',
      mitreId: 'T1071.001',
      sourceIp: '192.168.1.148',
      targetDeviceId: 'dev-iot',
      targetAlias: 'Unrecognized IoT Hub',
      protocol: 'TCP',
      port: 554,
      detail: 'New Espressif MAC a4:cf:12:84:f2:09 initiated unscheduled outbound socket to ASN 209588.',
    },
    {
      id: 'evt-1004',
      timestamp: '2026-12-17T17:48:32Z',
      clock: '17:48',
      severity: 'low',
      status: 'acknowledged',
      rule: 'Tailscale ACL key rotation verified',
      category: 'Identity & Access',
      mitreId: 'T1078',
      sourceIp: '100.64.0.12',
      targetDeviceId: 'dev-ts',
      targetAlias: 'Tailscale Exit Relay',
      protocol: 'UDP',
      port: 41641,
      detail: 'Node ephemeral WireGuard key rotated on schedule without packet loss.',
    },
    {
      id: 'evt-1003',
      timestamp: '2026-12-17T17:15:40Z',
      clock: '17:15',
      severity: 'high',
      status: 'mitigated',
      rule: 'Blocked RedLine exfiltration destination lookup',
      category: 'Threat Intel IOC Match',
      mitreId: 'T1041',
      sourceIp: '91.240.118.172',
      targetDeviceId: 'dev-ws',
      targetAlias: 'Workstation Alpha',
      protocol: 'HTTPS',
      port: 443,
      detail: 'Sysmon64 NetworkConnect matched 91.240.118.172 on Feodo/Spamhaus blocklist; socket dropped.',
      iocMatch: '91.240.118.172',
      playbookTriggered: 'Auto-Block Brute Force Sources',
    },
    {
      id: 'evt-1002',
      timestamp: '2026-12-17T16:40:11Z',
      clock: '16:40',
      severity: 'medium',
      status: 'acknowledged',
      rule: 'New ARP neighbor discovered on DMZ bridge',
      category: 'Network Discovery',
      mitreId: 'T1018',
      sourceIp: '192.168.1.148',
      targetDeviceId: 'dev-gw',
      targetAlias: 'OPNsense Gateway',
      protocol: 'ARP',
      port: 0,
      detail: 'DHCP lease assigned to esp32-cam-84f2.local; flagged for operator trust classification.',
    },
    {
      id: 'evt-1001',
      timestamp: '2026-12-17T15:52:05Z',
      clock: '15:52',
      severity: 'low',
      status: 'acknowledged',
      rule: 'Suricata EmergingThreats ruleset reload',
      category: 'Sensor Health',
      mitreId: 'T1562',
      sourceIp: '192.168.1.1',
      targetDeviceId: 'dev-gw',
      targetAlias: 'OPNsense Gateway',
      protocol: 'HTTPS',
      port: 443,
      detail: 'Loaded 42,180 active signatures across LAN and DMZ tap interfaces.',
    },
  ];
}

function createInitialBlocked(): BlockedEntry[] {
  return [
    {
      id: 'blk-01',
      indicator: '45.155.205.93',
      kind: 'ip',
      reason: 'Automated SSH credential brute-force against Proxmox Node 01',
      addedAt: '2026-12-17T18:22:15Z',
      source: 'playbook',
      expiresAt: null,
    },
    {
      id: 'blk-02',
      indicator: '91.240.118.172',
      kind: 'ip',
      reason: 'RedLine Infostealer C2 match (Spamhaus DROP)',
      addedAt: '2026-12-17T17:15:41Z',
      source: 'threat_feed',
      expiresAt: null,
    },
  ];
}

function createInitialResponseLog(): ResponseActionLog[] {
  return [
    {
      id: 'act-102',
      timestamp: '2026-12-17T18:22:15Z',
      playbookId: 'pb-ssh-block',
      playbookName: 'Auto-Block Brute Force Sources',
      actionType: 'BLOCK_IP',
      target: '45.155.205.93',
      reason: '18 SSH auth failures in 30s targeting Proxmox Node 01 (192.168.1.20)',
      automated: true,
      status: 'active',
      commandExecuted: 'pfctl -t homesiem_block -T add 45.155.205.93',
    },
    {
      id: 'act-101',
      timestamp: '2026-12-17T17:15:41Z',
      playbookId: 'pb-ssh-block',
      playbookName: 'Auto-Block Brute Force Sources',
      actionType: 'BLOCK_IP',
      target: '91.240.118.172',
      reason: 'Matched ThreatFox / Spamhaus DROP IOC during Workstation Alpha egress',
      automated: true,
      status: 'active',
      commandExecuted: 'pfctl -t homesiem_block -T add 91.240.118.172',
    },
  ];
}

function createInitialFlows(): PacketFlow[] {
  return [
    { id: 'fl-1', fromId: 'dev-ws', toId: 'dev-gw', protocol: 'HTTPS', app: 'HTTPS', bytesPerSec: 184000, flagged: false },
    { id: 'fl-2', fromId: 'dev-ws', toId: 'dev-pihole', protocol: 'DNS', app: 'DNS', bytesPerSec: 12400, flagged: false },
    { id: 'fl-3', fromId: 'dev-pve', toId: 'dev-nas', protocol: 'SMB', app: 'SMB', bytesPerSec: 642000, flagged: false },
    { id: 'fl-4', fromId: 'dev-gw', toId: 'dev-ext', protocol: 'QUIC', app: 'QUIC', bytesPerSec: 912000, flagged: false },
    { id: 'fl-5', fromId: 'dev-ts', toId: 'dev-pve', protocol: 'UDP', app: 'WireGuard', bytesPerSec: 158000, flagged: false },
    { id: 'fl-6', fromId: 'dev-iot', toId: 'dev-gw', protocol: 'TCP', app: 'RTSP', bytesPerSec: 94000, flagged: true },
  ];
}

export function createInitialState(): SiemSnapshot {
  const history = [3, 5, 4, 2, 6, 4, 2, 3, 5, 8, 12, 9, 6, 4, 7, 5, 9, 11, 15, 13, 8, 6, 7, 5];
  const sensors = createInitialSensors();
  const devices = createInitialDevices();
  const events = createInitialEvents();
  const threatFeed = createInitialThreatFeed();
  const playbooks = createInitialPlaybooks();
  const responseLog = createInitialResponseLog();
  const blockedIndicators = createInitialBlocked();
  const flows = createInitialFlows();

  const health: HostHealth = {
    cpu: 24,
    memory: 57,
    disk: 36,
    rxHistory: [22, 31, 44, 29, 36, 52, 64, 48, 39, 45, 58, 41, 35, 49, 61, 53],
    txHistory: [14, 19, 25, 18, 21, 33, 28, 22, 19, 26, 30, 24, 20, 28, 31, 25],
    rxMbps: 42.8,
    txMbps: 19.4,
  };

  return {
    posture: computePosture(events, devices, sensors),
    clock: '18:32',
    lastUpdated: '2026-12-17T18:32:50Z',
    paused: false,
    history,
    sensors,
    devices,
    events,
    threatFeed,
    playbooks,
    responseLog,
    blockedIndicators,
    flows,
    health,
    counts: computeCounts(events, history),
  };
}

export interface IngestEventInput {
  severity: Severity;
  rule: string;
  category: string;
  mitreId: string;
  sourceIp: string;
  targetDeviceId: string;
  protocol: Protocol;
  port: number;
  detail: string;
  iocMatch?: string;
  nowIso?: string;
}

function matchPlaybookForEvent(
  event: SecurityEvent,
  playbooks: PlaybookRule[],
): PlaybookRule | undefined {
  for (const pb of playbooks) {
    if (!pb.enabled) continue;
    if (
      pb.id === 'pb-ssh-block' &&
      (event.category === 'Credential Brute Force' || event.category === 'Threat Intel IOC Match') &&
      (event.severity === 'high' || event.severity === 'critical')
    ) {
      return pb;
    }
    if (
      pb.id === 'pb-dns-sinkhole' &&
      (event.protocol === 'DNS' || event.mitreId === 'T1071.004')
    ) {
      return pb;
    }
    if (
      pb.id === 'pb-iot-quarantine' &&
      (event.category === 'Lateral Discovery' || event.mitreId === 'T1046')
    ) {
      return pb;
    }
    if (
      pb.id === 'pb-smb-lock' &&
      (event.port === 445 || event.protocol === 'SMB') &&
      event.severity === 'critical'
    ) {
      return pb;
    }
  }
  return undefined;
}

export function ingestSecurityEvent(state: SiemSnapshot, input: IngestEventInput): SiemSnapshot {
  const nowIso = input.nowIso ?? new Date().toISOString();
  const targetDevice =
    state.devices.find((d) => d.id === input.targetDeviceId) ?? state.devices[0];

  const feedHit = state.threatFeed.find(
    (item) =>
      item.indicator.toLowerCase() === input.sourceIp.toLowerCase() ||
      (input.iocMatch && item.indicator.toLowerCase() === input.iocMatch.toLowerCase()),
  );

  const eventId = `evt-${Date.now().toString(36)}-${Math.floor(Math.random() * 900 + 100)}`;
  let newEvent: SecurityEvent = {
    id: eventId,
    timestamp: nowIso,
    clock: formatClock(nowIso),
    severity: input.severity,
    status: 'open',
    rule: input.rule,
    category: input.category,
    mitreId: input.mitreId,
    sourceIp: input.sourceIp,
    targetDeviceId: targetDevice.id,
    targetAlias: targetDevice.alias,
    protocol: input.protocol,
    port: input.port,
    detail: input.detail,
    iocMatch: input.iocMatch ?? feedHit?.indicator,
  };

  let nextBlocked = [...state.blockedIndicators];
  let nextResponseLog = [...state.responseLog];
  let nextDevices = state.devices.map((d) =>
    d.id === targetDevice.id
      ? {
          ...d,
          alertCount: d.alertCount + 1,
          riskScore: Math.min(99, d.riskScore + (input.severity === 'critical' ? 28 : 14)),
          lastSeen: nowIso,
        }
      : d,
  );
  let nextThreatFeed = [...state.threatFeed];
  let nextPlaybooks = [...state.playbooks];

  const matchedPlaybook = matchPlaybookForEvent(newEvent, nextPlaybooks);

  if (matchedPlaybook && matchedPlaybook.autonomous) {
    newEvent = {
      ...newEvent,
      status: 'mitigated',
      playbookTriggered: matchedPlaybook.name,
    };

    nextPlaybooks = nextPlaybooks.map((pb) =>
      pb.id === matchedPlaybook.id
        ? { ...pb, triggerCount: pb.triggerCount + 1, lastTriggered: nowIso }
        : pb,
    );

    const actionId = `act-${Date.now().toString(36)}-${Math.floor(Math.random() * 900 + 100)}`;

    if (matchedPlaybook.id === 'pb-dns-sinkhole') {
      const domainTarget = newEvent.iocMatch || input.sourceIp;
      if (!nextBlocked.some((b) => b.indicator.toLowerCase() === domainTarget.toLowerCase())) {
        nextBlocked.unshift({
          id: `blk-${Date.now().toString(36)}`,
          indicator: domainTarget,
          kind: 'domain',
          reason: `${matchedPlaybook.name}: ${input.rule}`,
          addedAt: nowIso,
          source: 'playbook',
          expiresAt: null,
        });
      }
      nextThreatFeed = nextThreatFeed.map((t) =>
        t.indicator.toLowerCase() === domainTarget.toLowerCase() ? { ...t, blocked: true } : t,
      );
      nextResponseLog.unshift({
        id: actionId,
        timestamp: nowIso,
        playbookId: matchedPlaybook.id,
        playbookName: matchedPlaybook.name,
        actionType: 'SINKHOLE_DOMAIN',
        target: domainTarget,
        reason: input.rule,
        automated: true,
        status: 'active',
        commandExecuted: `pihole --wild ${domainTarget} && conntrack -D -d ${input.sourceIp}`,
      });
    } else if (matchedPlaybook.id === 'pb-iot-quarantine') {
      nextDevices = nextDevices.map((d) =>
        d.id === targetDevice.id ? { ...d, trust: 'quarantined' } : d,
      );
      nextResponseLog.unshift({
        id: actionId,
        timestamp: nowIso,
        playbookId: matchedPlaybook.id,
        playbookName: matchedPlaybook.name,
        actionType: 'QUARANTINE_DEVICE',
        target: `${targetDevice.alias} (${targetDevice.ip})`,
        reason: input.rule,
        automated: true,
        status: 'active',
        commandExecuted: `opnsense-vlan isolate --mac ${targetDevice.mac} --vlan 99`,
      });
    } else if (matchedPlaybook.id === 'pb-smb-lock') {
      nextDevices = nextDevices.map((d) =>
        d.ip === input.sourceIp ? { ...d, trust: 'quarantined' } : d,
      );
      nextResponseLog.unshift({
        id: actionId,
        timestamp: nowIso,
        playbookId: matchedPlaybook.id,
        playbookName: matchedPlaybook.name,
        actionType: 'DROP_SMB_FLOW',
        target: `${input.sourceIp} -> ${targetDevice.ip}:445`,
        reason: input.rule,
        automated: true,
        status: 'active',
        commandExecuted: `pfctl -k ${input.sourceIp} && nft add rule inet filter forward ip saddr ${input.sourceIp} tcp dport 445 drop`,
      });
    } else {
      const ipTarget = input.sourceIp;
      if (!nextBlocked.some((b) => b.indicator === ipTarget)) {
        nextBlocked.unshift({
          id: `blk-${Date.now().toString(36)}`,
          indicator: ipTarget,
          kind: 'ip',
          reason: `${matchedPlaybook.name}: ${input.rule}`,
          addedAt: nowIso,
          source: 'playbook',
          expiresAt: null,
        });
      }
      nextThreatFeed = nextThreatFeed.map((t) =>
        t.indicator === ipTarget ? { ...t, blocked: true } : t,
      );
      nextResponseLog.unshift({
        id: actionId,
        timestamp: nowIso,
        playbookId: matchedPlaybook.id,
        playbookName: matchedPlaybook.name,
        actionType: 'BLOCK_IP',
        target: ipTarget,
        reason: input.rule,
        automated: true,
        status: 'active',
        commandExecuted: `pfctl -t homesiem_block -T add ${ipTarget}`,
      });
    }
  }

  const nextEvents = [newEvent, ...state.events].slice(0, 60);
  const nextHistory = [...state.history];
  nextHistory[nextHistory.length - 1] = (nextHistory[nextHistory.length - 1] ?? 0) + 1;

  const nextFlows = [
    {
      id: `fl-${Date.now().toString(36)}`,
      fromId: targetDevice.id,
      toId: targetDevice.id === 'dev-gw' ? 'dev-ext' : 'dev-gw',
      protocol: input.protocol,
      app: input.protocol,
      bytesPerSec: input.severity === 'critical' ? 540000 : 210000,
      flagged: newEvent.status === 'open',
    },
    ...state.flows.slice(0, 8),
  ];

  return {
    ...state,
    clock: formatClock(nowIso),
    lastUpdated: nowIso,
    events: nextEvents,
    history: nextHistory,
    devices: nextDevices,
    threatFeed: nextThreatFeed,
    playbooks: nextPlaybooks,
    blockedIndicators: nextBlocked,
    responseLog: nextResponseLog.slice(0, 50),
    flows: nextFlows,
    posture: computePosture(nextEvents, nextDevices, state.sensors),
    counts: computeCounts(nextEvents, nextHistory),
  };
}

export function triggerAttackScenario(
  state: SiemSnapshot,
  scenario: AttackScenarioId,
  nowIso?: string,
): SiemSnapshot {
  const ts = nowIso ?? new Date().toISOString();
  switch (scenario) {
    case 'ssh_bruteforce':
      return ingestSecurityEvent(state, {
        severity: 'critical',
        rule: 'Distributed SSH brute-force burst (42 auth failures / 15s)',
        category: 'Credential Brute Force',
        mitreId: 'T1110.001',
        sourceIp: '185.220.101.42',
        targetDeviceId: 'dev-pve',
        protocol: 'SSH',
        port: 22,
        detail:
          'CobaltStrike relay 185.220.101.42 attempted root dictionary auth against Proxmox Node 01.',
        iocMatch: '185.220.101.42',
        nowIso: ts,
      });
    case 'dns_c2_beacon':
      return ingestSecurityEvent(state, {
        severity: 'critical',
        rule: 'Covert DNS TXT C2 beacon detected (high Shannon entropy)',
        category: 'Command & Control',
        mitreId: 'T1071.004',
        sourceIp: '192.168.1.54',
        targetDeviceId: 'dev-pihole',
        protocol: 'DNS',
        port: 53,
        detail:
          'Workstation Alpha queried c2-update.telemetry-cdn.xyz 38 times/min with base32 encoded subdomains.',
        iocMatch: 'c2-update.telemetry-cdn.xyz',
        nowIso: ts,
      });
    case 'rogue_iot_scan':
      return ingestSecurityEvent(state, {
        severity: 'high',
        rule: 'Internal SYN port sweep across /24 LAN subnet',
        category: 'Lateral Discovery',
        mitreId: 'T1046',
        sourceIp: '192.168.1.148',
        targetDeviceId: 'dev-iot',
        protocol: 'TCP',
        port: 445,
        detail:
          'Unrecognized IoT Hub probed ports 22, 80, 445, 8006 on 14 internal hosts within 4 seconds.',
        nowIso: ts,
      });
    case 'smb_ransomware':
      return ingestSecurityEvent(state, {
        severity: 'critical',
        rule: 'Anomalous SMBv3 mass-rename & shadow copy probe',
        category: 'Impact / Lateral Movement',
        mitreId: 'T1021.002',
        sourceIp: '192.168.1.148',
        targetDeviceId: 'dev-nas',
        protocol: 'SMB',
        port: 445,
        detail:
          'Suricata + Synology audit logged rapid SMB tree connect + .locked file write attempts from 192.168.1.148.',
        nowIso: ts,
      });
  }
}

export function acknowledgeEvent(state: SiemSnapshot, eventId: string): SiemSnapshot {
  const nextEvents = state.events.map((e) =>
    e.id === eventId && e.status === 'open' ? { ...e, status: 'acknowledged' as const } : e,
  );
  return {
    ...state,
    events: nextEvents,
    posture: computePosture(nextEvents, state.devices, state.sensors),
    counts: computeCounts(nextEvents, state.history),
  };
}

export function mitigateEventManually(
  state: SiemSnapshot,
  eventId: string,
  nowIso?: string,
): SiemSnapshot {
  const ts = nowIso ?? new Date().toISOString();
  const target = state.events.find((e) => e.id === eventId);
  if (!target) return state;

  let nextBlocked = [...state.blockedIndicators];
  let nextDevices = [...state.devices];
  let nextThreatFeed = [...state.threatFeed];
  const nextResponseLog = [...state.responseLog];

  const isInternalIp = target.sourceIp.startsWith('192.168.') || target.sourceIp.startsWith('100.64.');

  if (target.iocMatch && target.iocMatch.includes('.') && !/^\d+\./.test(target.iocMatch)) {
    if (!nextBlocked.some((b) => b.indicator === target.iocMatch)) {
      nextBlocked.unshift({
        id: `blk-${Date.now().toString(36)}`,
        indicator: target.iocMatch,
        kind: 'domain',
        reason: `Manual operator sinkhole: ${target.rule}`,
        addedAt: ts,
        source: 'manual',
        expiresAt: null,
      });
    }
    nextThreatFeed = nextThreatFeed.map((t) =>
      t.indicator === target.iocMatch ? { ...t, blocked: true } : t,
    );
    nextResponseLog.unshift({
      id: `act-${Date.now().toString(36)}`,
      timestamp: ts,
      playbookId: 'manual-response',
      playbookName: 'Operator Incident Response',
      actionType: 'SINKHOLE_DOMAIN',
      target: target.iocMatch,
      reason: target.rule,
      automated: false,
      status: 'active',
      commandExecuted: `pihole --wild ${target.iocMatch}`,
    });
  } else if (isInternalIp) {
    nextDevices = nextDevices.map((d) =>
      d.id === target.targetDeviceId || d.ip === target.sourceIp
        ? { ...d, trust: 'quarantined' as const }
        : d,
    );
    nextResponseLog.unshift({
      id: `act-${Date.now().toString(36)}`,
      timestamp: ts,
      playbookId: 'manual-response',
      playbookName: 'Operator Incident Response',
      actionType: 'QUARANTINE_DEVICE',
      target: `${target.targetAlias} (${target.sourceIp})`,
      reason: target.rule,
      automated: false,
      status: 'active',
      commandExecuted: `opnsense-vlan isolate --ip ${target.sourceIp} --vlan 99`,
    });
  } else {
    if (!nextBlocked.some((b) => b.indicator === target.sourceIp)) {
      nextBlocked.unshift({
        id: `blk-${Date.now().toString(36)}`,
        indicator: target.sourceIp,
        kind: 'ip',
        reason: `Manual operator block: ${target.rule}`,
        addedAt: ts,
        source: 'manual',
        expiresAt: null,
      });
    }
    nextThreatFeed = nextThreatFeed.map((t) =>
      t.indicator === target.sourceIp ? { ...t, blocked: true } : t,
    );
    nextResponseLog.unshift({
      id: `act-${Date.now().toString(36)}`,
      timestamp: ts,
      playbookId: 'manual-response',
      playbookName: 'Operator Incident Response',
      actionType: 'BLOCK_IP',
      target: target.sourceIp,
      reason: target.rule,
      automated: false,
      status: 'active',
      commandExecuted: `pfctl -t homesiem_block -T add ${target.sourceIp}`,
    });
  }

  const nextEvents = state.events.map((e) =>
    e.id === eventId
      ? { ...e, status: 'mitigated' as const, playbookTriggered: 'Operator Response' }
      : e,
  );

  return {
    ...state,
    events: nextEvents,
    devices: nextDevices,
    threatFeed: nextThreatFeed,
    blockedIndicators: nextBlocked,
    responseLog: nextResponseLog.slice(0, 50),
    posture: computePosture(nextEvents, nextDevices, state.sensors),
    counts: computeCounts(nextEvents, state.history),
  };
}

export function togglePlaybookSetting(
  state: SiemSnapshot,
  playbookId: string,
  field: 'enabled' | 'autonomous',
): SiemSnapshot {
  return {
    ...state,
    playbooks: state.playbooks.map((pb) =>
      pb.id === playbookId ? { ...pb, [field]: !pb[field] } : pb,
    ),
  };
}

export function setDeviceTrust(
  state: SiemSnapshot,
  deviceId: string,
  trust: DeviceTrust,
  nowIso?: string,
): SiemSnapshot {
  const ts = nowIso ?? new Date().toISOString();
  const device = state.devices.find((d) => d.id === deviceId);
  if (!device) return state;

  const nextDevices = state.devices.map((d) =>
    d.id === deviceId
      ? {
          ...d,
          trust,
          riskScore: trust === 'trusted' ? Math.min(d.riskScore, 20) : d.riskScore,
        }
      : d,
  );

  const nextResponseLog = [...state.responseLog];
  if (trust === 'quarantined' && device.trust !== 'quarantined') {
    nextResponseLog.unshift({
      id: `act-${Date.now().toString(36)}`,
      timestamp: ts,
      playbookId: 'device-policy',
      playbookName: 'Asset Isolation Policy',
      actionType: 'QUARANTINE_DEVICE',
      target: `${device.alias} (${device.ip})`,
      reason: 'Operator placed device in quarantine VLAN 99',
      automated: false,
      status: 'active',
      commandExecuted: `opnsense-vlan isolate --mac ${device.mac} --vlan 99`,
    });
  } else if (trust === 'trusted' && device.trust === 'quarantined') {
    nextResponseLog.unshift({
      id: `act-${Date.now().toString(36)}`,
      timestamp: ts,
      playbookId: 'device-policy',
      playbookName: 'Asset Isolation Policy',
      actionType: 'RELEASE_HOST',
      target: `${device.alias} (${device.ip})`,
      reason: 'Operator restored device to trusted LAN profile',
      automated: false,
      status: 'active',
      commandExecuted: `opnsense-vlan restore --mac ${device.mac}`,
    });
  }

  return {
    ...state,
    devices: nextDevices,
    responseLog: nextResponseLog.slice(0, 50),
    posture: computePosture(state.events, nextDevices, state.sensors),
  };
}

export function blockIndicator(
  state: SiemSnapshot,
  indicator: string,
  kind: 'ip' | 'domain',
  reason: string,
  nowIso?: string,
): SiemSnapshot {
  const ts = nowIso ?? new Date().toISOString();
  const normalized = indicator.trim().toLowerCase();
  if (!normalized) return state;

  const alreadyBlocked = state.blockedIndicators.some(
    (b) => b.indicator.toLowerCase() === normalized,
  );
  const nextBlocked = alreadyBlocked
    ? state.blockedIndicators
    : [
        {
          id: `blk-${Date.now().toString(36)}`,
          indicator: normalized,
          kind,
          reason,
          addedAt: ts,
          source: 'manual' as const,
          expiresAt: null,
        },
        ...state.blockedIndicators,
      ];

  const nextThreatFeed = state.threatFeed.map((t) =>
    t.indicator.toLowerCase() === normalized ? { ...t, blocked: true } : t,
  );

  const nextResponseLog = alreadyBlocked
    ? state.responseLog
    : [
        {
          id: `act-${Date.now().toString(36)}`,
          timestamp: ts,
          playbookId: 'threat-intel-block',
          playbookName: 'Threat Intel Enforcement',
          actionType: kind === 'domain' ? ('SINKHOLE_DOMAIN' as const) : ('BLOCK_IP' as const),
          target: normalized,
          reason,
          automated: false,
          status: 'active' as const,
          commandExecuted:
            kind === 'domain'
              ? `pihole --wild ${normalized}`
              : `pfctl -t homesiem_block -T add ${normalized}`,
        },
        ...state.responseLog,
      ];

  return {
    ...state,
    blockedIndicators: nextBlocked,
    threatFeed: nextThreatFeed,
    responseLog: nextResponseLog.slice(0, 50),
  };
}

export function unblockIndicator(
  state: SiemSnapshot,
  indicator: string,
  nowIso?: string,
): SiemSnapshot {
  const ts = nowIso ?? new Date().toISOString();
  const normalized = indicator.trim().toLowerCase();

  const nextBlocked = state.blockedIndicators.filter(
    (b) => b.indicator.toLowerCase() !== normalized,
  );
  const nextThreatFeed = state.threatFeed.map((t) =>
    t.indicator.toLowerCase() === normalized ? { ...t, blocked: false } : t,
  );
  const nextResponseLog = state.responseLog.map((log) =>
    log.target.toLowerCase() === normalized && log.status === 'active'
      ? { ...log, status: 'reverted' as const }
      : log,
  );

  nextResponseLog.unshift({
    id: `act-${Date.now().toString(36)}`,
    timestamp: ts,
    playbookId: 'policy-rollback',
    playbookName: 'Policy Rollback',
    actionType: 'UNBLOCK_IP',
    target: normalized,
    reason: 'Operator removed indicator from active Gateway blocklist',
    automated: false,
    status: 'active',
    commandExecuted: `pfctl -t homesiem_block -T delete ${normalized}`,
  });

  return {
    ...state,
    blockedIndicators: nextBlocked,
    threatFeed: nextThreatFeed,
    responseLog: nextResponseLog.slice(0, 50),
  };
}

export function revertResponseAction(
  state: SiemSnapshot,
  actionId: string,
  nowIso?: string,
): SiemSnapshot {
  const target = state.responseLog.find((r) => r.id === actionId);
  if (!target || target.status === 'reverted') return state;

  let next = {
    ...state,
    responseLog: state.responseLog.map((r) =>
      r.id === actionId ? { ...r, status: 'reverted' as const } : r,
    ),
  };

  if (target.actionType === 'BLOCK_IP' || target.actionType === 'SINKHOLE_DOMAIN') {
    next = unblockIndicator(next, target.target, nowIso);
  } else if (target.actionType === 'QUARANTINE_DEVICE') {
    const matchedDev = next.devices.find((d) => target.target.includes(d.ip));
    if (matchedDev) {
      next = setDeviceTrust(next, matchedDev.id, 'trusted', nowIso);
    }
  }

  return next;
}

export function tickTelemetry(state: SiemSnapshot, nowIso?: string): SiemSnapshot {
  if (state.paused) return state;
  const ts = nowIso ?? new Date().toISOString();

  const jitter = (base: number, min: number, max: number, spread: number) =>
    Math.round(Math.max(min, Math.min(max, base + (Math.random() - 0.5) * spread)));

  const rxNew = jitter(state.health.rxMbps, 12, 180, 14);
  const txNew = jitter(state.health.txMbps, 6, 95, 8);

  const nextHealth: HostHealth = {
    cpu: jitter(state.health.cpu, 14, 78, 6),
    memory: jitter(state.health.memory, 42, 82, 3),
    disk: state.health.disk,
    rxMbps: Number((rxNew + Math.random() * 0.9).toFixed(1)),
    txMbps: Number((txNew + Math.random() * 0.9).toFixed(1)),
    rxHistory: [...state.health.rxHistory.slice(1), rxNew],
    txHistory: [...state.health.txHistory.slice(1), txNew],
  };

  const nextFlows = state.flows.map((f) => ({
    ...f,
    bytesPerSec: Math.max(4000, Math.round(f.bytesPerSec * (0.85 + Math.random() * 0.3))),
  }));

  const nextSensors = state.sensors.map((s) => ({
    ...s,
    latencyMs: Math.max(1, s.latencyMs + Math.round((Math.random() - 0.5) * 2)),
    eventsPerSec: Math.max(1, s.eventsPerSec + Math.round((Math.random() - 0.5) * 6)),
  }));

  return {
    ...state,
    clock: formatClock(ts),
    lastUpdated: ts,
    health: nextHealth,
    flows: nextFlows,
    sensors: nextSensors,
  };
}

export function addMonitoredDevice(
  state: SiemSnapshot,
  input: AddDeviceInput,
  nowIso?: string,
): SiemSnapshot {
  const ts = nowIso ?? new Date().toISOString();
  const cleanIp = input.ip.trim();
  if (detectIndicatorType(cleanIp) !== 'ip') {
    throw new Error('Device IP must be a valid IPv4 address.');
  }
  const cleanAlias = input.alias.trim().slice(0, 48);
  if (!cleanAlias) {
    throw new Error('Device alias is required.');
  }
  if (state.devices.some((d) => d.ip === cleanIp)) {
    throw new Error(`A monitored device with IP ${cleanIp} already exists.`);
  }

  const newDevice: NetworkDevice = {
    id: `dev-${Date.now().toString(36)}-${Math.floor(Math.random() * 900 + 100)}`,
    alias: cleanAlias,
    hostname: input.hostname.trim().slice(0, 64) || `${cleanAlias.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.home.arpa`,
    ip: cleanIp,
    mac: input.mac.trim().slice(0, 24) || '00:00:00:00:00:00',
    zone: input.zone,
    vendor: input.vendor.trim().slice(0, 48) || 'Home Lab Asset',
    os: input.os.trim().slice(0, 48) || 'Linux / Embedded',
    trust: 'trusted',
    openPorts: input.openPorts.filter((p) => Number.isInteger(p) && p > 0 && p <= 65535).slice(0, 12),
    alertCount: 0,
    riskScore: input.openPorts.some((p) => p === 23 || p === 21) ? 58 : 12,
    rxKbps: 120,
    txKbps: 80,
    lastSeen: ts,
  };

  const nextDevices = [...state.devices, newDevice];
  const newFlow: PacketFlow = {
    id: `fl-${Date.now().toString(36)}`,
    fromId: newDevice.id,
    toId: 'dev-gw',
    protocol: 'HTTPS',
    app: 'HTTPS',
    bytesPerSec: 48000,
    flagged: false,
  };
  const nextFlows: PacketFlow[] = [newFlow, ...state.flows].slice(0, 10);

  return {
    ...state,
    devices: nextDevices,
    flows: nextFlows,
    posture: computePosture(state.events, nextDevices, state.sensors),
  };
}

export function ingestExternalLog(
  state: SiemSnapshot,
  input: ExternalLogIngestInput,
  nowIso?: string,
): SiemSnapshot {
  const ts = nowIso ?? new Date().toISOString();
  const cleanRule = input.rule.trim().slice(0, 160);
  if (!cleanRule) {
    throw new Error('Event rule/summary is required.');
  }
  const sourceIp = input.sourceIp.trim();
  if (detectIndicatorType(sourceIp) !== 'ip') {
    throw new Error('sourceIp must be a valid IPv4 address.');
  }

  let workingState = state;
  const targetNeedle = (input.targetAlias || '').trim().toLowerCase();
  let targetDevice = workingState.devices.find(
    (d) =>
      (targetNeedle &&
        (d.alias.toLowerCase() === targetNeedle ||
          d.hostname.toLowerCase() === targetNeedle)) ||
      d.ip === sourceIp,
  );

  // Auto-discover internal hosts seen in external collector logs
  if (!targetDevice && isPrivateOrReservedIp(sourceIp) && targetNeedle) {
    const discovered: NetworkDevice = {
      id: `dev-${Date.now().toString(36)}`,
      alias: input.targetAlias!.trim().slice(0, 48),
      hostname: `${input.targetAlias!.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-')}.home.arpa`,
      ip: sourceIp,
      mac: 'unknown',
      zone: 'LAN',
      vendor: input.source || 'Collector Discovery',
      os: 'Discovered Host',
      trust: 'review',
      openPorts: input.port ? [input.port] : [],
      alertCount: 0,
      riskScore: 42,
      rxKbps: 64,
      txKbps: 40,
      lastSeen: ts,
    };
    workingState = {
      ...workingState,
      devices: [...workingState.devices, discovered],
    };
    targetDevice = discovered;
  }

  const resolvedTarget = targetDevice ?? workingState.devices[0];
  const severity: Severity = input.severity ?? 'medium';
  const protocol: Protocol = input.protocol ?? 'TCP';
  const port = Number.isInteger(input.port) && input.port! >= 0 && input.port! <= 65535 ? input.port! : 443;

  return ingestSecurityEvent(workingState, {
    severity,
    rule: cleanRule,
    category: input.category?.trim() || 'Collector Telemetry',
    mitreId: input.mitreId?.trim() || 'T1071',
    sourceIp,
    targetDeviceId: resolvedTarget.id,
    protocol,
    port,
    detail:
      input.detail?.trim() ||
      `Ingested from ${input.source || 'external collector'} (${sourceIp} -> ${resolvedTarget.alias}).`,
    nowIso: ts,
  });
}

export function applyHardeningFix(
  state: SiemSnapshot,
  findingId: string,
  nowIso?: string,
): SiemSnapshot {
  const ts = nowIso ?? new Date().toISOString();
  const report = evaluateHardeningAudit(state);
  const finding = report.findings.find((f) => f.id === findingId);
  if (!finding || finding.passed) return state;

  switch (finding.remediationType) {
    case 'quarantine_device':
      return finding.targetId
        ? setDeviceTrust(state, finding.targetId, 'quarantined', ts)
        : state;

    case 'enable_autonomous': {
      if (!finding.targetId) return state;
      let next = state;
      const pb = next.playbooks.find((p) => p.id === finding.targetId);
      if (pb && !pb.enabled) {
        next = togglePlaybookSetting(next, pb.id, 'enabled');
      }
      if (pb && !pb.autonomous) {
        next = togglePlaybookSetting(next, pb.id, 'autonomous');
      }
      return next;
    }

    case 'block_iocs': {
      let next = state;
      for (const ioc of next.threatFeed) {
        if (
          (ioc.type === 'ip' || ioc.type === 'domain') &&
          (ioc.severity === 'critical' || ioc.severity === 'high') &&
          !ioc.blocked
        ) {
          next = blockIndicator(
            next,
            ioc.indicator,
            ioc.type,
            `Hardening audit enforcement: ${ioc.threatFamily}`,
            ts,
          );
        }
      }
      return next;
    }

    case 'ack_open_events': {
      let next = state;
      for (const evt of next.events) {
        if (evt.status === 'open') {
          next = mitigateEventManually(next, evt.id, ts);
        }
      }
      return next;
    }

    default:
      return state;
  }
}

export function applyHostScanResult(
  state: SiemSnapshot,
  targetIp: string,
  openPorts: number[],
  nowIso?: string,
): SiemSnapshot {
  const ts = nowIso ?? new Date().toISOString();
  const assessed = assessPortRisks(openPorts);
  const matchingDevice = state.devices.find((d) => d.ip === targetIp);
  if (!matchingDevice) {
    return state;
  }

  const nextDevices = state.devices.map((d) => {
    if (d.id !== matchingDevice.id) return d;
    const mergedPorts =
      openPorts.length > 0
        ? Array.from(new Set(openPorts)).sort((a, b) => a - b)
        : d.openPorts;
    return {
      ...d,
      openPorts: mergedPorts,
      riskScore: openPorts.length > 0 ? Math.max(d.riskScore, assessed.riskScore) : d.riskScore,
      lastSeen: ts,
    };
  });

  let nextState: SiemSnapshot = {
    ...state,
    devices: nextDevices,
    lastUpdated: ts,
    clock: formatClock(ts),
    posture: computePosture(state.events, nextDevices, state.sensors),
  };

  const criticalOrHighPorts = assessed.ports.filter(
    (p) => p.risk === 'critical' || p.risk === 'high',
  );
  if (criticalOrHighPorts.length > 0 && matchingDevice.trust !== 'quarantined') {
    const firstRisky = criticalOrHighPorts[0];
    nextState = ingestSecurityEvent(nextState, {
      severity: firstRisky.risk === 'critical' ? 'critical' : 'high',
      rule: `Active LAN scan detected exposed ${firstRisky.service} (${firstRisky.port}/TCP) on ${matchingDevice.alias}`,
      category: 'Attack Surface Exposure',
      mitreId: 'T1046',
      sourceIp: targetIp,
      targetDeviceId: matchingDevice.id,
      protocol: 'TCP',
      port: firstRisky.port,
      detail: `${assessed.summary} Recommendation: ${firstRisky.note}`,
      nowIso: ts,
    });
  }

  return nextState;
}

export function mitigateAllOpenEvents(
  state: SiemSnapshot,
  nowIso?: string,
): SiemSnapshot {
  const ts = nowIso ?? new Date().toISOString();
  let next = state;
  for (const evt of state.events) {
    if (evt.status === 'open') {
      next = mitigateEventManually(next, evt.id, ts);
    }
  }
  return next;
}

