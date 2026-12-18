export type PostureLevel = 'SECURE' | 'WATCH' | 'ALERT';

export type ThemeVariant = 'classic' | 'dusk';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type EventStatus = 'open' | 'mitigated' | 'acknowledged';

export type Protocol =
  | 'TCP'
  | 'UDP'
  | 'ICMP'
  | 'ARP'
  | 'IPv6'
  | 'DNS'
  | 'HTTPS'
  | 'SSH'
  | 'SMB'
  | 'QUIC';

export type DeviceZone = 'CORE' | 'LAN' | 'DMZ' | 'VM' | 'NET';

export type DeviceTrust = 'trusted' | 'review' | 'quarantined';

export type SensorName = 'Sysmon64' | 'WinDefend' | 'Tailscale' | 'npcap' | 'Suricata';

export interface SensorState {
  name: SensorName;
  short: string;
  status: 'running' | 'degraded' | 'offline';
  latencyMs: number;
  eventsPerSec: number;
}

export interface NetworkDevice {
  id: string;
  alias: string;
  hostname: string;
  ip: string;
  mac: string;
  zone: DeviceZone;
  vendor: string;
  os: string;
  trust: DeviceTrust;
  openPorts: number[];
  alertCount: number;
  riskScore: number;
  rxKbps: number;
  txKbps: number;
  lastSeen: string;
}

export interface ThreatIndicator {
  id: string;
  indicator: string;
  type: 'ip' | 'domain' | 'hash' | 'cve';
  threatFamily: string;
  mitreId: string;
  mitreName: string;
  confidence: number;
  severity: Severity;
  source: string;
  asn?: string;
  country?: string;
  firstSeen: string;
  lastSeen: string;
  blocked: boolean;
  description: string;
}

export interface AiTriageResult {
  summary: string;
  riskAssessment: string;
  recommendedActions: string[];
  mitreTechnique: string;
  confidence: number;
  analyzedAt: string;
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  clock: string;
  severity: Severity;
  status: EventStatus;
  rule: string;
  category: string;
  mitreId: string;
  sourceIp: string;
  targetDeviceId: string;
  targetAlias: string;
  protocol: Protocol;
  port: number;
  detail: string;
  iocMatch?: string;
  playbookTriggered?: string;
  aiAnalysis?: AiTriageResult;
}

export interface PlaybookRule {
  id: string;
  name: string;
  description: string;
  triggerCondition: string;
  actionLabel: string;
  autonomous: boolean;
  enabled: boolean;
  triggerCount: number;
  lastTriggered?: string;
  mitreCoverage: string[];
}

export type ResponseActionType =
  | 'BLOCK_IP'
  | 'QUARANTINE_DEVICE'
  | 'SINKHOLE_DOMAIN'
  | 'DROP_SMB_FLOW'
  | 'RELEASE_HOST'
  | 'UNBLOCK_IP';

export interface ResponseActionLog {
  id: string;
  timestamp: string;
  playbookId: string;
  playbookName: string;
  actionType: ResponseActionType;
  target: string;
  reason: string;
  automated: boolean;
  status: 'active' | 'reverted';
  commandExecuted: string;
}

export interface BlockedEntry {
  id: string;
  indicator: string;
  kind: 'ip' | 'domain';
  reason: string;
  addedAt: string;
  source: 'playbook' | 'manual' | 'threat_feed';
  expiresAt: string | null;
}

export interface PacketFlow {
  id: string;
  fromId: string;
  toId: string;
  protocol: Protocol;
  app: string;
  bytesPerSec: number;
  flagged: boolean;
}

export interface HostHealth {
  cpu: number;
  memory: number;
  disk: number;
  rxHistory: number[];
  txHistory: number[];
  rxMbps: number;
  txMbps: number;
}

export type AttackScenarioId =
  | 'ssh_bruteforce'
  | 'dns_c2_beacon'
  | 'rogue_iot_scan'
  | 'smb_ransomware';

export interface SiemSnapshot {
  posture: PostureLevel;
  clock: string;
  lastUpdated: string;
  paused: boolean;
  history: number[];
  sensors: SensorState[];
  devices: NetworkDevice[];
  events: SecurityEvent[];
  threatFeed: ThreatIndicator[];
  playbooks: PlaybookRule[];
  responseLog: ResponseActionLog[];
  blockedIndicators: BlockedEntry[];
  flows: PacketFlow[];
  health: HostHealth;
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    open: number;
    mitigated: number;
    acknowledged: number;
    total24h: number;
  };
}

export interface IocLookupResult {
  query: string;
  detectedType: 'ip' | 'domain' | 'hash' | 'cve' | 'unknown';
  matched: boolean;
  verdict: 'malicious' | 'suspicious' | 'clean' | 'invalid';
  riskScore: number;
  blocked: boolean;
  indicator: ThreatIndicator | null;
  relatedEventCount: number;
  guidance: string;
  liveSourcesChecked: string[];
}

export type FirewallPlatform = 'opnsense' | 'nftables' | 'pihole' | 'windows';

export type HardeningRemediationType =
  | 'quarantine_device'
  | 'enable_autonomous'
  | 'block_iocs'
  | 'ack_open_events'
  | 'none';

export interface HardeningFinding {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  passed: boolean;
  detail: string;
  remediationType: HardeningRemediationType;
  actionLabel?: string;
  targetId?: string;
}

export interface HardeningAuditReport {
  score: number;
  passedCount: number;
  totalChecks: number;
  findings: HardeningFinding[];
}

export interface AddDeviceInput {
  alias: string;
  hostname: string;
  ip: string;
  mac: string;
  zone: DeviceZone;
  os: string;
  vendor: string;
  openPorts: number[];
}

export interface ExternalLogIngestInput {
  source?: string;
  severity?: Severity;
  category?: string;
  rule: string;
  mitreId?: string;
  sourceIp: string;
  targetAlias?: string;
  protocol?: Protocol;
  port?: number;
  detail?: string;
}

export interface PortRiskInfo {
  port: number;
  service: string;
  risk: Severity | 'info';
  note: string;
}

export interface HostScanResult {
  targetIp: string;
  scannedAt: string;
  reachable: boolean;
  openPorts: PortRiskInfo[];
  riskScore: number;
  summary: string;
}

