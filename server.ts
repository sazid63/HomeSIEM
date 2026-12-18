import 'dotenv/config';
import crypto from 'node:crypto';
import net from 'node:net';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI } from '@google/genai';
import {
  acknowledgeEvent,
  addMonitoredDevice,
  applyHardeningFix,
  applyHostScanResult,
  blockIndicator,
  createInitialState,
  ingestExternalLog,
  mitigateAllOpenEvents,
  mitigateEventManually,
  revertResponseAction,
  setDeviceTrust,
  tickTelemetry,
  togglePlaybookSetting,
  triggerAttackScenario,
  unblockIndicator,
} from './src/engine/siemEngine.ts';
import {
  assessPortRisks,
  generateFirewallExport,
  HOME_PORT_CATALOG,
} from './src/engine/hardening.ts';
import {
  correlateIoc,
  detectIndicatorType,
  isPrivateOrReservedIp,
} from './src/engine/threatIntel.ts';
import type {
  AiTriageResult,
  AttackScenarioId,
  DeviceTrust,
  DeviceZone,
  FirewallPlatform,
  HostScanResult,
  Protocol,
  Severity,
  SiemSnapshot,
  ThreatIndicator,
} from './src/types/siem.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const VALID_SCENARIOS = new Set<AttackScenarioId>([
  'ssh_bruteforce',
  'dns_c2_beacon',
  'rogue_iot_scan',
  'smb_ransomware',
]);
const VALID_TRUST = new Set<DeviceTrust>(['trusted', 'review', 'quarantined']);
const VALID_ZONES = new Set<DeviceZone>(['CORE', 'LAN', 'DMZ', 'VM', 'NET']);
const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low']);
const VALID_PROTOCOLS = new Set<Protocol>([
  'TCP',
  'UDP',
  'ICMP',
  'ARP',
  'IPv6',
  'DNS',
  'HTTPS',
  'SSH',
  'SMB',
  'QUIC',
]);
const VALID_FW_PLATFORMS = new Set<FirewallPlatform>([
  'opnsense',
  'nftables',
  'pihole',
  'windows',
]);

function resolveStateFilePath(): string | null {
  const configured = process.env.HOMESIEM_STATE_FILE?.trim() || '.data/homesiem-state.json';
  const resolved = path.resolve(__dirname, configured);
  if (!resolved.startsWith(__dirname + path.sep)) {
    return null;
  }
  return resolved;
}

const STATE_FILE = resolveStateFilePath();

function loadPersistedState(): SiemSnapshot {
  if (!STATE_FILE) return createInitialState();
  try {
    if (fs.existsSync(STATE_FILE)) {
      const raw = fs.readFileSync(STATE_FILE, 'utf8');
      const parsed = JSON.parse(raw) as SiemSnapshot;
      if (parsed && Array.isArray(parsed.devices) && Array.isArray(parsed.events)) {
        return parsed;
      }
    }
  } catch {
    // Fall back to fresh initial state if file is unreadable or corrupt
  }
  return createInitialState();
}

let persistTimer: ReturnType<typeof setTimeout> | null = null;
function schedulePersist(snapshot: SiemSnapshot): void {
  if (!STATE_FILE) return;
  if (persistTimer) clearTimeout(persistTimer);
  persistTimer = setTimeout(() => {
    try {
      fs.mkdirSync(path.dirname(STATE_FILE), { recursive: true });
      fs.writeFileSync(STATE_FILE, JSON.stringify(snapshot, null, 2), 'utf8');
    } catch {
      // Ignore write failures in read-only sandboxes
    }
  }, 400);
}

let siemState: SiemSnapshot = loadPersistedState();
const sseClients = new Set<Response>();

function broadcastState(snapshot: SiemSnapshot): void {
  const payload = `data: ${JSON.stringify(snapshot)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(payload);
    } catch {
      sseClients.delete(client);
    }
  }
}

function updateState(
  updater: (prev: SiemSnapshot) => SiemSnapshot,
  persist = true,
): SiemSnapshot {
  siemState = updater(siemState);
  broadcastState(siemState);
  if (persist) {
    schedulePersist(siemState);
  }
  return siemState;
}

// Background telemetry tick every 2.5 seconds
setInterval(() => {
  if (!siemState.paused && sseClients.size > 0) {
    updateState((prev) => tickTelemetry(prev), false);
  }
}, 2500);

interface ShodanInternetDbResponse {
  ip?: string;
  ports?: number[];
  hostnames?: string[];
  vulns?: string[];
  tags?: string[];
}

async function fetchLivePublicIntel(
  query: string,
  kind: 'ip' | 'domain' | 'hash' | 'cve' | 'unknown',
): Promise<{
  extraMatches: ThreatIndicator[];
  sourcesChecked: string[];
  liveNote?: string;
}> {
  const sourcesChecked: string[] = [];
  const extraMatches: ThreatIndicator[] = [];

  if (kind === 'ip' && !isPrivateOrReservedIp(query)) {
    try {
      const targetUrl = new URL(`https://internetdb.shodan.io/${encodeURIComponent(query)}`);
      const resp = await fetch(targetUrl, {
        signal: AbortSignal.timeout(2200),
        headers: { Accept: 'application/json' },
      });
      sourcesChecked.push('Shodan InternetDB (Live)');
      if (resp.ok) {
        const data = (await resp.json()) as ShodanInternetDbResponse;
        const vulns = Array.isArray(data.vulns) ? data.vulns : [];
        const ports = Array.isArray(data.ports) ? data.ports : [];
        const tags = Array.isArray(data.tags) ? data.tags : [];
        if (vulns.length > 0 || tags.includes('malware') || tags.includes('botnet')) {
          extraMatches.push({
            id: `live-shodan-${query}`,
            indicator: query,
            type: 'ip',
            threatFamily: tags.length > 0 ? `Exposed Host (${tags.join(', ')})` : 'Vulnerable Public Host',
            mitreId: 'T1190',
            mitreName: 'Exploit Public-Facing Application',
            confidence: vulns.length > 0 ? 84 : 65,
            severity: vulns.length > 2 ? 'high' : 'medium',
            source: 'Shodan InternetDB (Live)',
            firstSeen: new Date().toISOString(),
            lastSeen: new Date().toISOString(),
            blocked: false,
            description: `Open ports: ${ports.slice(0, 8).join(', ') || 'none'} · CVEs: ${vulns.slice(0, 5).join(', ') || 'none'}`,
          });
        }
        return {
          extraMatches,
          sourcesChecked,
          liveNote: `Live Shodan InternetDB: ${ports.length} open ports, ${vulns.length} CVEs${data.hostnames?.length ? ` (${data.hostnames[0]})` : ''}.`,
        };
      }
    } catch {
      // External network may be restricted; fall back cleanly to local IOC store
    }
  }

  if (kind === 'domain') {
    try {
      const dohUrl = new URL('https://dns.google/resolve');
      dohUrl.searchParams.set('name', query);
      dohUrl.searchParams.set('type', 'A');
      const resp = await fetch(dohUrl, {
        signal: AbortSignal.timeout(2200),
        headers: { Accept: 'application/json' },
      });
      sourcesChecked.push('Google Public DNS (Live)');
      if (resp.ok) {
        const data = (await resp.json()) as { Status?: number; Answer?: Array<{ data?: string }> };
        const answers = (data.Answer ?? []).map((a) => a.data).filter(Boolean);
        return {
          extraMatches,
          sourcesChecked,
          liveNote:
            answers.length > 0
              ? `Live DNS A records: ${answers.slice(0, 3).join(', ')}`
              : `Live DNS status: ${data.Status === 3 ? 'NXDOMAIN' : 'No A record'}`,
        };
      }
    } catch {
      // Graceful fallback
    }
  }

  return { extraMatches, sourcesChecked };
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

async function startServer(): Promise<void> {
  const app = express();
  app.use(express.json({ limit: '256kb' }));

  app.get('/api/state', (_req: Request, res: Response) => {
    res.json(siemState);
  });

  app.get('/api/stream', (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    sseClients.add(res);
    res.write(`data: ${JSON.stringify(siemState)}\n\n`);

    req.on('close', () => {
      sseClients.delete(res);
    });
  });

  app.post('/api/pause', (_req: Request, res: Response) => {
    const next = updateState((prev) => ({ ...prev, paused: !prev.paused }));
    res.json(next);
  });

  app.post('/api/refresh', (_req: Request, res: Response) => {
    const next = updateState((prev) => tickTelemetry({ ...prev, paused: false }));
    res.json(next);
  });

  app.post('/api/simulate', (req: Request, res: Response) => {
    const rawScenario = typeof req.body?.scenario === 'string' ? req.body.scenario : 'ssh_bruteforce';
    if (!VALID_SCENARIOS.has(rawScenario as AttackScenarioId)) {
      res.status(400).json({ error: 'Invalid simulation scenario.' });
      return;
    }
    const next = updateState((prev) =>
      triggerAttackScenario(prev, rawScenario as AttackScenarioId),
    );
    res.json(next);
  });

  app.post('/api/sweep', (_req: Request, res: Response) => {
    // Runs a defensive posture sweep: cycles through threat correlation and simulates a probe
    const scenarios: AttackScenarioId[] = [
      'ssh_bruteforce',
      'dns_c2_beacon',
      'rogue_iot_scan',
      'smb_ransomware',
    ];
    const pick = scenarios[siemState.events.length % scenarios.length];
    const next = updateState((prev) => triggerAttackScenario(tickTelemetry(prev), pick));
    res.json({ state: next, scenarioEvaluated: pick });
  });

  app.post('/api/events/:id/ack', (req: Request, res: Response) => {
    const eventId = String(req.params.id || '').trim();
    if (!eventId) {
      res.status(400).json({ error: 'Missing event ID.' });
      return;
    }
    const next = updateState((prev) => acknowledgeEvent(prev, eventId));
    res.json(next);
  });

  app.post('/api/events/:id/mitigate', (req: Request, res: Response) => {
    const eventId = String(req.params.id || '').trim();
    if (!eventId) {
      res.status(400).json({ error: 'Missing event ID.' });
      return;
    }
    const next = updateState((prev) => mitigateEventManually(prev, eventId));
    res.json(next);
  });

  app.post('/api/events/mitigate-all', (_req: Request, res: Response) => {
    const next = updateState((prev) => mitigateAllOpenEvents(prev));
    res.json(next);
  });

  app.post('/api/playbooks/:id/toggle', (req: Request, res: Response) => {
    const playbookId = String(req.params.id || '').trim();
    const field = req.body?.field === 'autonomous' ? 'autonomous' : 'enabled';
    const next = updateState((prev) => togglePlaybookSetting(prev, playbookId, field));
    res.json(next);
  });

  app.post('/api/response/:id/revert', (req: Request, res: Response) => {
    const actionId = String(req.params.id || '').trim();
    const next = updateState((prev) => revertResponseAction(prev, actionId));
    res.json(next);
  });

  app.post('/api/devices/:id/trust', (req: Request, res: Response) => {
    const deviceId = String(req.params.id || '').trim();
    const trust = req.body?.trust;
    if (typeof trust !== 'string' || !VALID_TRUST.has(trust as DeviceTrust)) {
      res.status(400).json({ error: 'Trust must be trusted, review, or quarantined.' });
      return;
    }
    const next = updateState((prev) => setDeviceTrust(prev, deviceId, trust as DeviceTrust));
    res.json(next);
  });

  app.post('/api/intel/lookup', async (req: Request, res: Response) => {
    const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
    if (!query || query.length > 128) {
      res.status(400).json({ error: 'Provide an IPv4 address, domain, SHA-256 hash, or CVE.' });
      return;
    }
    const kind = detectIndicatorType(query);
    const live = await fetchLivePublicIntel(query, kind);
    const result = correlateIoc(
      query,
      siemState.threatFeed,
      siemState.blockedIndicators,
      siemState.events,
      live.extraMatches,
    );
    const enrichedResult = {
      ...result,
      liveSourcesChecked: Array.from(
        new Set([...result.liveSourcesChecked, ...live.sourcesChecked]),
      ),
      guidance: live.liveNote ? `${result.guidance} ${live.liveNote}` : result.guidance,
    };
    res.json(enrichedResult);
  });

  app.post('/api/intel/block', (req: Request, res: Response) => {
    const indicator = typeof req.body?.indicator === 'string' ? req.body.indicator.trim() : '';
    const reason =
      typeof req.body?.reason === 'string' && req.body.reason.trim()
        ? req.body.reason.trim().slice(0, 160)
        : 'Operator threat intelligence block';
    const detected = detectIndicatorType(indicator);
    if (detected !== 'ip' && detected !== 'domain') {
      res.status(400).json({ error: 'Only valid IPv4 addresses or domains can be blocked.' });
      return;
    }
    const next = updateState((prev) =>
      blockIndicator(prev, indicator, detected, reason),
    );
    res.json(next);
  });

  app.post('/api/intel/unblock', (req: Request, res: Response) => {
    const indicator = typeof req.body?.indicator === 'string' ? req.body.indicator.trim() : '';
    if (!indicator) {
      res.status(400).json({ error: 'Indicator is required.' });
      return;
    }
    const next = updateState((prev) => unblockIndicator(prev, indicator));
    res.json(next);
  });

  app.post('/api/devices', (req: Request, res: Response) => {
    const alias = typeof req.body?.alias === 'string' ? req.body.alias.trim() : '';
    const hostname = typeof req.body?.hostname === 'string' ? req.body.hostname.trim() : '';
    const ip = typeof req.body?.ip === 'string' ? req.body.ip.trim() : '';
    const mac = typeof req.body?.mac === 'string' ? req.body.mac.trim() : '';
    const os = typeof req.body?.os === 'string' ? req.body.os.trim() : '';
    const vendor = typeof req.body?.vendor === 'string' ? req.body.vendor.trim() : '';
    const zoneRaw = typeof req.body?.zone === 'string' ? req.body.zone.trim().toUpperCase() : 'LAN';
    const zone: DeviceZone = VALID_ZONES.has(zoneRaw as DeviceZone)
      ? (zoneRaw as DeviceZone)
      : 'LAN';
    const openPortsRaw = Array.isArray(req.body?.openPorts) ? req.body.openPorts : [];
    const openPorts = openPortsRaw
      .map((p: unknown) => Number(p))
      .filter((p: number) => Number.isInteger(p) && p > 0 && p <= 65535);

    try {
      const next = updateState((prev) =>
        addMonitoredDevice(prev, {
          alias,
          hostname,
          ip,
          mac,
          zone,
          os,
          vendor,
          openPorts,
        }),
      );
      res.status(201).json(next);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to register device.',
      });
    }
  });

  app.post('/api/hardening/fix', (req: Request, res: Response) => {
    const findingId = typeof req.body?.findingId === 'string' ? req.body.findingId.trim() : '';
    if (!findingId) {
      res.status(400).json({ error: 'findingId is required.' });
      return;
    }
    const next = updateState((prev) => applyHardeningFix(prev, findingId));
    res.json(next);
  });

  app.get('/api/firewall/export', (req: Request, res: Response) => {
    const rawPlatform =
      typeof req.query.platform === 'string' ? req.query.platform.trim().toLowerCase() : 'opnsense';
    const platform: FirewallPlatform = VALID_FW_PLATFORMS.has(rawPlatform as FirewallPlatform)
      ? (rawPlatform as FirewallPlatform)
      : 'opnsense';
    const ruleset = generateFirewallExport(siemState, platform);
    res.type('text/plain').send(ruleset);
  });

  app.post('/api/ingest', (req: Request, res: Response) => {
    const expectedToken = process.env.HOMESIEM_INGEST_TOKEN?.trim();
    if (expectedToken) {
      const authHeader = req.headers.authorization || '';
      const provided = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      const a = Buffer.from(provided);
      const b = Buffer.from(expectedToken);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(401).json({ error: 'Invalid or missing ingest Bearer token.' });
        return;
      }
    }

    const rule = typeof req.body?.rule === 'string' ? req.body.rule.trim() : '';
    const sourceIp = typeof req.body?.sourceIp === 'string' ? req.body.sourceIp.trim() : '';
    const severityRaw =
      typeof req.body?.severity === 'string' ? req.body.severity.trim().toLowerCase() : 'medium';
    const protocolRaw =
      typeof req.body?.protocol === 'string' ? req.body.protocol.trim().toUpperCase() : 'TCP';
    const portNum = Number(req.body?.port ?? 443);

    try {
      const next = updateState((prev) =>
        ingestExternalLog(prev, {
          source: typeof req.body?.source === 'string' ? req.body.source.trim() : undefined,
          severity: VALID_SEVERITIES.has(severityRaw as Severity)
            ? (severityRaw as Severity)
            : 'medium',
          category: typeof req.body?.category === 'string' ? req.body.category.trim() : undefined,
          rule,
          mitreId: typeof req.body?.mitreId === 'string' ? req.body.mitreId.trim() : undefined,
          sourceIp,
          targetAlias:
            typeof req.body?.targetAlias === 'string' ? req.body.targetAlias.trim() : undefined,
          protocol: VALID_PROTOCOLS.has(protocolRaw as Protocol)
            ? (protocolRaw as Protocol)
            : 'TCP',
          port: Number.isInteger(portNum) ? portNum : 443,
          detail: typeof req.body?.detail === 'string' ? req.body.detail.trim() : undefined,
        }),
      );
      res.status(201).json({ ok: true, event: next.events[0], state: next });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Invalid log ingestion payload.',
      });
    }
  });

  app.post('/api/reset', (_req: Request, res: Response) => {
    const next = updateState(() => createInitialState());
    res.json(next);
  });

  app.post('/api/scan', async (req: Request, res: Response) => {
    const targetIp = typeof req.body?.ip === 'string' ? req.body.ip.trim() : '';
    if (detectIndicatorType(targetIp) !== 'ip') {
      res.status(400).json({ error: 'Enter a valid IPv4 address on your local network.' });
      return;
    }
    // Strictly allow RFC1918 LAN subnets or loopback; block public WAN & cloud metadata 169.254.x.x
    const parts = targetIp.split('.').map(Number);
    const isRfc1918OrLoopback =
      parts[0] === 10 ||
      parts[0] === 127 ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168);

    if (!isRfc1918OrLoopback) {
      res.status(400).json({
        error: 'Active port scanning is restricted to private RFC1918 LAN subnets or loopback (127.0.0.1).',
      });
      return;
    }

    const probePort = (port: number): Promise<boolean> =>
      new Promise((resolve) => {
        const socket = new net.Socket();
        let settled = false;
        const finish = (open: boolean) => {
          if (!settled) {
            settled = true;
            socket.destroy();
            resolve(open);
          }
        };
        socket.setTimeout(320);
        socket.once('connect', () => finish(true));
        socket.once('timeout', () => finish(false));
        socket.once('error', () => finish(false));
        socket.connect(port, targetIp);
      });

    const portsToProbe = HOME_PORT_CATALOG.map((c) => c.port);
    const probeResults = await Promise.all(
      portsToProbe.map(async (port) => ({ port, open: await probePort(port) })),
    );
    const openPorts = probeResults.filter((r) => r.open).map((r) => r.port);
    const assessed = assessPortRisks(openPorts);

    const next = updateState((prev) => applyHostScanResult(prev, targetIp, openPorts));
    const scan: HostScanResult = {
      targetIp,
      scannedAt: new Date().toISOString(),
      reachable: openPorts.length > 0,
      openPorts: assessed.ports,
      riskScore: assessed.riskScore,
      summary: assessed.summary,
    };

    res.json({ scan, state: next });
  });

  app.get('/api/collectors/:name', (req: Request, res: Response) => {
    const allowlist: Record<string, string> = {
      'homesiem-agent.sh': path.resolve(__dirname, 'collectors/homesiem-agent.sh'),
      'homesiem-windows.ps1': path.resolve(__dirname, 'collectors/homesiem-windows.ps1'),
    };
    const filePath = allowlist[String(req.params.name || '')];
    if (!filePath || !fs.existsSync(filePath)) {
      res.status(404).send('Collector script not found.');
      return;
    }
    res.type('text/plain').sendFile(filePath);
  });

  app.post('/api/ai/triage', async (req: Request, res: Response) => {
    const eventId = typeof req.body?.eventId === 'string' ? req.body.eventId.trim() : '';
    const event = siemState.events.find((e) => e.id === eventId);
    if (!event) {
      res.status(404).json({ error: 'Security event not found.' });
      return;
    }

    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error:
          'Gemini API key is not configured in Settings > Secrets. Add GEMINI_API_KEY to enable live AI incident triage.',
      });
      return;
    }

    try {
      const prompt = [
        'Analyze this home-lab SIEM security event and provide concise SOC incident response guidance.',
        `Rule: ${event.rule}`,
        `Category: ${event.category} (MITRE ${event.mitreId})`,
        `Severity: ${event.severity} | Status: ${event.status}`,
        `Source IP: ${event.sourceIp} -> Target: ${event.targetAlias} (${event.protocol}/${event.port})`,
        `Detail: ${event.detail}`,
        `IOC Match: ${event.iocMatch ?? 'None'}`,
      ].join('\n');

      const interaction = await ai.interactions.create({
        model: 'gemini-4-hydrogen',
        input: prompt,
        system_instruction:
          'You are a Principal Incident Responder for a home-lab SIEM (OPNsense, Suricata, Pi-hole, Tailscale, Sysmon). Keep responses crisp, accurate, and actionable.',
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              summary: {
                type: 'string',
                description: 'Two-sentence executive summary of what happened.',
              },
              riskAssessment: {
                type: 'string',
                description: 'Potential lateral movement or exposure impact.',
              },
              mitreTechnique: {
                type: 'string',
                description: 'MITRE ATT&CK ID and technique name.',
              },
              confidence: {
                type: 'integer',
                description: 'Confidence score from 0 to 100.',
              },
              recommendedActions: {
                type: 'array',
                items: { type: 'string' },
                description: '2 to 4 concrete containment or hardening steps.',
              },
            },
            required: [
              'summary',
              'riskAssessment',
              'mitreTechnique',
              'confidence',
              'recommendedActions',
            ],
          },
        },
      });

      const rawText = interaction.output_text?.trim();
      if (!rawText) {
        res.status(502).json({ error: 'Empty response received from Gemini analysis service.' });
        return;
      }

      const parsed = JSON.parse(rawText) as Omit<AiTriageResult, 'analyzedAt'>;
      const triage: AiTriageResult = {
        summary: parsed.summary,
        riskAssessment: parsed.riskAssessment,
        mitreTechnique: parsed.mitreTechnique,
        confidence: Math.max(0, Math.min(100, Number(parsed.confidence) || 85)),
        recommendedActions: Array.isArray(parsed.recommendedActions)
          ? parsed.recommendedActions.slice(0, 4)
          : [],
        analyzedAt: new Date().toISOString(),
      };

      const next = updateState((prev) => ({
        ...prev,
        events: prev.events.map((e) => (e.id === eventId ? { ...e, aiAnalysis: triage } : e)),
      }));

      res.json({ triage, state: next });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'AI analysis failed.';
      res.status(502).json({ error: message });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`HomeSIEM server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start HomeSIEM server:', err);
  process.exit(1);
});
