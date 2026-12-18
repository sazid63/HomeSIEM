import type {
  BlockedEntry,
  IocLookupResult,
  SecurityEvent,
  ThreatIndicator,
} from '../types/siem.ts';

export function createInitialThreatFeed(): ThreatIndicator[] {
  return [
    {
      id: 'ioc-01',
      indicator: '45.155.205.93',
      type: 'ip',
      threatFamily: 'Mirai / SSH Credential Harvester',
      mitreId: 'T1110.001',
      mitreName: 'Brute Force: Password Guessing',
      confidence: 96,
      severity: 'high',
      source: 'AbuseIPDB + Suricata ET',
      asn: 'AS49870 · Stark Industries Solutions',
      country: 'NL',
      firstSeen: '2026-12-16T08:14:00Z',
      lastSeen: '2026-12-17T18:22:00Z',
      blocked: true,
      description: 'Automated scanner targeting exposed SSH and Telnet gateways across residential broadband blocks.',
    },
    {
      id: 'ioc-02',
      indicator: '185.220.101.42',
      type: 'ip',
      threatFamily: 'CobaltStrike Beacon Relay',
      mitreId: 'T1071.001',
      mitreName: 'Application Layer Protocol: Web',
      confidence: 94,
      severity: 'critical',
      source: 'ThreatFox + EmergingThreats',
      asn: 'AS205100 · F3 Netze e.V.',
      country: 'DE',
      firstSeen: '2026-12-15T19:40:00Z',
      lastSeen: '2026-12-17T18:10:00Z',
      blocked: false,
      description: 'Known command-and-control exit relay associated with staged PowerShell and Linux ELF payloads.',
    },
    {
      id: 'ioc-03',
      indicator: 'c2-update.telemetry-cdn.xyz',
      type: 'domain',
      threatFamily: 'DNS Tunneling / Exfil Channel',
      mitreId: 'T1071.004',
      mitreName: 'Application Layer Protocol: DNS',
      confidence: 91,
      severity: 'critical',
      source: 'URLhaus + Pi-hole ThreatList',
      asn: 'AS13335 · Edge Proxy',
      country: 'US',
      firstSeen: '2026-12-17T02:05:00Z',
      lastSeen: '2026-12-17T18:29:00Z',
      blocked: false,
      description: 'High-entropy TXT record query endpoint used for covert C2 command polling over UDP/53.',
    },
    {
      id: 'ioc-04',
      indicator: '91.240.118.172',
      type: 'ip',
      threatFamily: 'RedLine Infostealer C2',
      mitreId: 'T1041',
      mitreName: 'Exfiltration Over C2 Channel',
      confidence: 89,
      severity: 'high',
      source: 'Spamhaus DROP + Feodo Tracker',
      asn: 'AS209588 · Chang Way Technologies',
      country: 'RU',
      firstSeen: '2026-12-14T11:30:00Z',
      lastSeen: '2026-12-17T17:45:00Z',
      blocked: true,
      description: 'Active stealer drop server harvesting browser credentials and cryptocurrency wallet files.',
    },
    {
      id: 'ioc-05',
      indicator: 'cdn-sync.edge-mirror.top',
      type: 'domain',
      threatFamily: 'AsyncRAT Payload Stager',
      mitreId: 'T1105',
      mitreName: 'Ingress Tool Transfer',
      confidence: 87,
      severity: 'high',
      source: 'ThreatFox IOC Feed',
      country: 'SG',
      firstSeen: '2026-12-16T21:12:00Z',
      lastSeen: '2026-12-17T16:58:00Z',
      blocked: false,
      description: 'Newly registered domain serving obfuscated .NET remote access trojan droppers.',
    },
    {
      id: 'ioc-06',
      indicator: 'CVE-2024-3094',
      type: 'cve',
      threatFamily: 'liblzma / SSHD Supply Chain Backdoor',
      mitreId: 'T1195.002',
      mitreName: 'Compromise Software Supply Chain',
      confidence: 99,
      severity: 'critical',
      source: 'CISA KEV + NVD',
      firstSeen: '2024-03-29T00:00:00Z',
      lastSeen: '2026-12-17T12:00:00Z',
      blocked: true,
      description: 'Critical authentication bypass hook in compromised xz-utils 5.6.0/5.6.1 binaries.',
    },
    {
      id: 'ioc-07',
      indicator: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      type: 'hash',
      threatFamily: 'Linux/XorDDoS ELF Implant',
      mitreId: 'T1543.002',
      mitreName: 'Create or Modify System Process: Systemd Service',
      confidence: 93,
      severity: 'high',
      source: 'MalwareBazaar',
      firstSeen: '2026-12-16T04:10:00Z',
      lastSeen: '2026-12-17T15:18:00Z',
      blocked: true,
      description: 'Persistence binary targeting ARM and x86_64 homelab Linux containers via weak SSH credentials.',
    },
  ];
}

const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DOMAIN_REGEX = /^(?=.{4,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$/;
const SHA256_REGEX = /^[a-fA-F0-9]{64}$/;
const CVE_REGEX = /^CVE-\d{4}-\d{4,7}$/i;

export function detectIndicatorType(
  rawQuery: string,
): 'ip' | 'domain' | 'hash' | 'cve' | 'unknown' {
  const q = rawQuery.trim();
  if (IPV4_REGEX.test(q)) return 'ip';
  if (CVE_REGEX.test(q)) return 'cve';
  if (SHA256_REGEX.test(q)) return 'hash';
  if (DOMAIN_REGEX.test(q)) return 'domain';
  return 'unknown';
}

export function isPrivateOrReservedIp(ip: string): boolean {
  if (!IPV4_REGEX.test(ip)) return false;
  const parts = ip.split('.').map(Number);
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  if (a === 192 && b === 0 && parts[2] === 2) return true; // RFC 5737 TEST-NET-1
  return false;
}

export function correlateIoc(
  rawQuery: string,
  indicators: ThreatIndicator[],
  blockedEntries: BlockedEntry[],
  events: SecurityEvent[],
  extraFeedMatches: ThreatIndicator[] = [],
): IocLookupResult {
  const query = rawQuery.trim();
  const detectedType = detectIndicatorType(query);

  if (!query || detectedType === 'unknown') {
    return {
      query,
      detectedType: 'unknown',
      matched: false,
      verdict: 'invalid',
      riskScore: 0,
      blocked: false,
      indicator: null,
      relatedEventCount: 0,
      guidance: 'Enter a valid IPv4 address, domain name, SHA-256 hash, or CVE identifier (e.g. 185.220.101.42).',
      liveSourcesChecked: [],
    };
  }

  const normalized = detectedType === 'cve' ? query.toUpperCase() : query.toLowerCase();
  const combined = [...indicators, ...extraFeedMatches];
  const matchedIndicator =
    combined.find((item) => item.indicator.toLowerCase() === normalized.toLowerCase()) ?? null;

  const isBlocked = blockedEntries.some(
    (b) => b.indicator.toLowerCase() === normalized.toLowerCase(),
  );

  const relatedEventCount = events.filter(
    (e) =>
      e.sourceIp.toLowerCase() === normalized.toLowerCase() ||
      (e.iocMatch && e.iocMatch.toLowerCase() === normalized.toLowerCase()) ||
      e.detail.toLowerCase().includes(normalized.toLowerCase()),
  ).length;

  if (matchedIndicator) {
    return {
      query: normalized,
      detectedType,
      matched: true,
      verdict: matchedIndicator.confidence >= 80 ? 'malicious' : 'suspicious',
      riskScore: matchedIndicator.confidence,
      blocked: isBlocked || matchedIndicator.blocked,
      indicator: matchedIndicator,
      relatedEventCount,
      guidance: isBlocked
        ? 'Indicator is matched in active threat feeds and enforced on the Gateway blocklist.'
        : 'High-confidence threat intelligence match. Recommend immediate Gateway block or DNS sinkhole.',
      liveSourcesChecked: ['HomeSIEM Local IOC Store', 'ThreatFox Feed', 'Suricata EmergingThreats'],
    };
  }

  if (detectedType === 'ip' && isPrivateOrReservedIp(normalized)) {
    return {
      query: normalized,
      detectedType,
      matched: false,
      verdict: 'clean',
      riskScore: 8,
      blocked: isBlocked,
      indicator: null,
      relatedEventCount,
      guidance: 'RFC1918 / reserved internal address. Inspect local device inventory for lateral behavior.',
      liveSourcesChecked: ['HomeSIEM Local IOC Store', 'RFC1918 Subnet Classifier'],
    };
  }

  // Heuristic domain entropy check for suspicious DGA / tunneling patterns
  if (detectedType === 'domain') {
    const label = normalized.split('.')[0] ?? '';
    const hasSuspiciousTld = /\.(xyz|top|tk|pw|click|gq)$/i.test(normalized);
    const hasHighDigits = (label.match(/\d/g)?.length ?? 0) >= 4 || label.length > 26;
    if (hasSuspiciousTld && hasHighDigits) {
      return {
        query: normalized,
        detectedType,
        matched: false,
        verdict: 'suspicious',
        riskScore: 68,
        blocked: isBlocked,
        indicator: null,
        relatedEventCount,
        guidance: 'Elevated domain heuristic score (high-entropy label on high-risk TLD). Monitor DNS queries or sinkhole.',
        liveSourcesChecked: ['HomeSIEM Local IOC Store', 'Domain Entropy Analyzer'],
      };
    }
  }

  return {
    query: normalized,
    detectedType,
    matched: false,
    verdict: 'clean',
    riskScore: isBlocked ? 50 : 12,
    blocked: isBlocked,
    indicator: null,
    relatedEventCount,
    guidance: isBlocked
      ? 'No external threat feed hit, but indicator is manually blocked in your Gateway policy.'
      : 'No active threat intelligence hits across checked feeds.',
    liveSourcesChecked: ['HomeSIEM Local IOC Store', 'ThreatFox Feed', 'Suricata EmergingThreats'],
  };
}
