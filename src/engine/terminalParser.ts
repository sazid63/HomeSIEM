import type { AttackScenarioId, SiemSnapshot } from '../types/siem.ts';
import { correlateIoc } from './threatIntel.ts';

export interface TerminalOutputLine {
  id: string;
  tone: 'info' | 'ok' | 'warn' | 'error' | 'dim';
  text: string;
}

export type TerminalMutation =
  | { kind: 'none' }
  | { kind: 'clear' }
  | { kind: 'block'; indicator: string; indicatorKind: 'ip' | 'domain' }
  | { kind: 'unblock'; indicator: string }
  | { kind: 'quarantine'; deviceId: string }
  | { kind: 'release'; deviceId: string }
  | { kind: 'simulate'; scenario: AttackScenarioId }
  | { kind: 'toggle_pause' };

export interface TerminalParseResult {
  lines: TerminalOutputLine[];
  mutation: TerminalMutation;
}

function line(tone: TerminalOutputLine['tone'], text: string): TerminalOutputLine {
  return {
    id: `term-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`,
    tone,
    text,
  };
}

export function executeTerminalCommand(
  rawInput: string,
  state: SiemSnapshot,
): TerminalParseResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { lines: [], mutation: { kind: 'none' } };
  }

  const parts = trimmed.split(/\s+/);
  const cmd = parts[0].toLowerCase();
  const arg = parts[1] ?? '';

  switch (cmd) {
    case 'help':
    case '?':
      return {
        mutation: { kind: 'none' },
        lines: [
          line('info', 'HomeSIEM SOC Terminal Commands:'),
          line('dim', '  status                     Show posture, sensors, and event counters'),
          line('dim', '  events [open|critical]     List recent security alerts'),
          line('dim', '  devices                    List monitored hosts & trust state'),
          line('dim', '  lookup <ip|domain|cve>     Query local + threat feed intelligence'),
          line('dim', '  block <ip|domain>          Enforce Gateway drop / DNS sinkhole'),
          line('dim', '  unblock <ip|domain>        Remove indicator from Gateway blocklist'),
          line('dim', '  quarantine <device_alias>  Isolate internal device to VLAN 99'),
          line('dim', '  release <device_alias>     Restore quarantined device to trusted LAN'),
          line('dim', '  simulate <ssh|dns|iot|smb> Trigger live defense drill'),
          line('dim', '  pause                      Pause or resume live telemetry stream'),
          line('dim', '  clear                      Clear terminal output buffer'),
        ],
      };

    case 'clear':
      return { lines: [], mutation: { kind: 'clear' } };

    case 'pause':
    case 'resume':
      return {
        mutation: { kind: 'toggle_pause' },
        lines: [
          line(
            'ok',
            state.paused
              ? 'Resuming real-time telemetry stream.'
              : 'Telemetry stream paused for forensic inspection.',
          ),
        ],
      };

    case 'status': {
      const running = state.sensors.filter((s) => s.status === 'running').length;
      return {
        mutation: { kind: 'none' },
        lines: [
          line(
            state.posture === 'ALERT'
              ? 'error'
              : state.posture === 'WATCH'
                ? 'warn'
                : 'ok',
            `POSTURE: ${state.posture} | CLOCK: ${state.clock} | SENSORS: ${running}/${state.sensors.length} RUNNING`,
          ),
          line(
            'info',
            `EVENTS 24H: ${state.counts.total24h} | OPEN: ${state.counts.open} | AUTO-MITIGATED: ${state.counts.mitigated} | BLOCKS: ${state.blockedIndicators.length}`,
          ),
        ],
      };
    }

    case 'events': {
      const filter = arg.toLowerCase();
      const matched = state.events
        .filter((e) => {
          if (!filter) return true;
          if (filter === 'open') return e.status === 'open';
          return e.severity === filter;
        })
        .slice(0, 6);

      if (matched.length === 0) {
        return {
          mutation: { kind: 'none' },
          lines: [line('dim', `No events matching filter "${filter || 'all'}".`)],
        };
      }

      return {
        mutation: { kind: 'none' },
        lines: matched.map((e) =>
          line(
            e.severity === 'critical'
              ? 'error'
              : e.severity === 'high'
                ? 'warn'
                : 'info',
            `[${e.clock}] ${e.severity.toUpperCase().padEnd(8)} ${e.status.toUpperCase().padEnd(12)} ${e.sourceIp} -> ${e.targetAlias} | ${e.rule}`,
          ),
        ),
      };
    }

    case 'devices':
      return {
        mutation: { kind: 'none' },
        lines: state.devices.map((d) =>
          line(
            d.trust === 'quarantined' ? 'error' : d.trust === 'review' ? 'warn' : 'ok',
            `${d.zone.padEnd(4)} ${d.ip.padEnd(15)} ${d.trust.toUpperCase().padEnd(12)} ${d.alias} (alerts: ${d.alertCount})`,
          ),
        ),
      };

    case 'lookup': {
      if (!arg) {
        return {
          mutation: { kind: 'none' },
          lines: [line('warn', 'Usage: lookup <ip|domain|sha256|cve>')],
        };
      }
      const res = correlateIoc(arg, state.threatFeed, state.blockedIndicators, state.events);
      return {
        mutation: { kind: 'none' },
        lines: [
          line(
            res.verdict === 'malicious'
              ? 'error'
              : res.verdict === 'suspicious'
                ? 'warn'
                : res.verdict === 'invalid'
                  ? 'warn'
                  : 'ok',
            `IOC ${res.query || arg} [${res.detectedType}] -> VERDICT: ${res.verdict.toUpperCase()} (score ${res.riskScore}/100, blocked: ${res.blocked ? 'YES' : 'NO'})`,
          ),
          line('dim', `  ${res.guidance}`),
        ],
      };
    }

    case 'block': {
      if (!arg) {
        return {
          mutation: { kind: 'none' },
          lines: [line('warn', 'Usage: block <ip|domain>')],
        };
      }
      const res = correlateIoc(arg, state.threatFeed, state.blockedIndicators, state.events);
      if (res.detectedType !== 'ip' && res.detectedType !== 'domain') {
        return {
          mutation: { kind: 'none' },
          lines: [line('error', `Cannot block "${arg}": provide a valid IPv4 address or domain.`)],
        };
      }
      return {
        mutation: { kind: 'block', indicator: res.query, indicatorKind: res.detectedType },
        lines: [
          line(
            'ok',
            `Enforcing Gateway ${res.detectedType === 'domain' ? 'DNS sinkhole' : 'drop rule'} for ${res.query}...`,
          ),
        ],
      };
    }

    case 'unblock': {
      if (!arg) {
        return {
          mutation: { kind: 'none' },
          lines: [line('warn', 'Usage: unblock <ip|domain>')],
        };
      }
      return {
        mutation: { kind: 'unblock', indicator: arg },
        lines: [line('ok', `Removing ${arg} from active blocklist...`)],
      };
    }

    case 'quarantine': {
      if (!arg) {
        return {
          mutation: { kind: 'none' },
          lines: [line('warn', 'Usage: quarantine <device-ip-or-name>')],
        };
      }
      const needle = parts.slice(1).join(' ').toLowerCase();
      const dev = state.devices.find(
        (d) =>
          d.ip === needle ||
          d.id.toLowerCase() === needle ||
          d.alias.toLowerCase().includes(needle) ||
          d.hostname.toLowerCase().includes(needle),
      );
      if (!dev) {
        return {
          mutation: { kind: 'none' },
          lines: [line('error', `Device "${parts.slice(1).join(' ')}" not found in inventory.`)],
        };
      }
      return {
        mutation: { kind: 'quarantine', deviceId: dev.id },
        lines: [line('warn', `Isolating ${dev.alias} (${dev.ip}) to Quarantine VLAN 99...`)],
      };
    }

    case 'release': {
      if (!arg) {
        return {
          mutation: { kind: 'none' },
          lines: [line('warn', 'Usage: release <device-ip-or-name>')],
        };
      }
      const needle = parts.slice(1).join(' ').toLowerCase();
      const dev = state.devices.find(
        (d) =>
          d.ip === needle ||
          d.id.toLowerCase() === needle ||
          d.alias.toLowerCase().includes(needle) ||
          d.hostname.toLowerCase().includes(needle),
      );
      if (!dev) {
        return {
          mutation: { kind: 'none' },
          lines: [line('error', `Device "${parts.slice(1).join(' ')}" not found in inventory.`)],
        };
      }
      return {
        mutation: { kind: 'release', deviceId: dev.id },
        lines: [line('ok', `Restoring ${dev.alias} (${dev.ip}) to trusted LAN profile...`)],
      };
    }

    case 'simulate': {
      const map: Record<string, AttackScenarioId> = {
        ssh: 'ssh_bruteforce',
        dns: 'dns_c2_beacon',
        iot: 'rogue_iot_scan',
        smb: 'smb_ransomware',
      };
      const scenario = map[arg.toLowerCase()] ?? 'ssh_bruteforce';
      return {
        mutation: { kind: 'simulate', scenario },
        lines: [line('warn', `Injecting synthetic defense drill: ${scenario}...`)],
      };
    }

    default:
      return {
        mutation: { kind: 'none' },
        lines: [
          line('error', `Unknown command "${cmd}". Type "help" for available HomeSIEM commands.`),
        ],
      };
  }
}
