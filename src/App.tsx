import { useCallback, useEffect, useState } from 'react';
import { BookOpen, Pause, Play, RefreshCw, Terminal as TerminalIcon } from 'lucide-react';
import { createInitialState } from './engine/siemEngine.ts';
import { evaluateHardeningAudit } from './engine/hardening.ts';
import type {
  AddDeviceInput,
  AttackScenarioId,
  DeviceTrust,
  HostScanResult,
  SecurityEvent,
  SiemSnapshot,
  ThemeVariant,
} from './types/siem.ts';
import { PostureShield } from './components/PostureShield.tsx';
import { EventVolumeChart, HostHealthPanel, TriageBreakdown } from './components/TerminalCharts.tsx';
import { NetworkTopologyCanvas } from './components/NetworkTopologyCanvas.tsx';
import { EventsTable } from './components/EventsTable.tsx';
import { ThreatIntelView } from './components/ThreatIntelView.tsx';
import { PlaybooksView } from './components/PlaybooksView.tsx';
import { DevicesView } from './components/DevicesView.tsx';
import { TerminalConsole } from './components/TerminalConsole.tsx';
import { EventDetailDrawer } from './components/EventDetailDrawer.tsx';
import { SetupDeployModal } from './components/SetupDeployModal.tsx';

type NavTab = 'overview' | 'topology' | 'intel' | 'playbooks' | 'devices';

export default function App() {
  const [siem, setSiem] = useState<SiemSnapshot>(() => createInitialState());
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [theme, setTheme] = useState<ThemeVariant>('classic');
  const [terminalOpen, setTerminalOpen] = useState(true);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [analyzingId, setAnalyzingId] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [selectedScenario, setSelectedScenario] = useState<AttackScenarioId>('ssh_bruteforce');
  const [actionBanner, setActionBanner] = useState<string | null>(null);
  const [setupOpen, setSetupOpen] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    let active = true;
    fetch('/api/state')
      .then((r) => (r.ok ? r.json() : null))
      .then((data: SiemSnapshot | null) => {
        if (active && data) setSiem(data);
      })
      .catch(() => {
        // Keep seeded initial state if backend unavailable
      });

    const source = new EventSource('/api/stream');
    source.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data) as SiemSnapshot;
        if (active) setSiem(parsed);
      } catch {
        // Ignore malformed SSE tick
      }
    };

    return () => {
      active = false;
      source.close();
    };
  }, []);

  const postAndSync = useCallback(async (url: string, body?: Record<string, unknown>) => {
    try {
      const resp = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
      });
      if (resp.ok) {
        const data = await resp.json();
        const nextState: SiemSnapshot = data.state ?? data;
        if (nextState && typeof nextState.posture === 'string') {
          setSiem(nextState);
        }
        return data;
      }
    } catch {
      // Ignore transient network errors
    }
    return null;
  }, []);

  const handleTogglePause = useCallback(async () => {
    await postAndSync('/api/pause');
  }, [postAndSync]);

  const handleRefresh = useCallback(async () => {
    await postAndSync('/api/refresh');
  }, [postAndSync]);

  // Keyboard shortcuts matching original HomeSIEM (Space = pause/resume, R = refresh)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const isTyping =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable);
      if (isTyping) return;

      if (e.code === 'Space') {
        e.preventDefault();
        void handleTogglePause();
      } else if (e.key === 'r' || e.key === 'R') {
        e.preventDefault();
        void handleRefresh();
      } else if (e.key === '1') {
        setActiveTab('overview');
      } else if (e.key === '2') {
        setActiveTab('topology');
      } else if (e.key === '3') {
        setActiveTab('intel');
      } else if (e.key === '4') {
        setActiveTab('playbooks');
      } else if (e.key === '5') {
        setActiveTab('devices');
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleTogglePause, handleRefresh]);

  const handleRunDefenseSweep = async () => {
    const result = await postAndSync('/api/sweep');
    if (result?.scenarioEvaluated) {
      setActionBanner(`Defense sweep evaluated ${String(result.scenarioEvaluated).replaceAll('_', ' ')}.`);
    } else {
      setActionBanner('Defense sweep completed across all perimeter sensors.');
    }
  };

  const handleSimulateScenario = async (scenario: AttackScenarioId) => {
    await postAndSync('/api/simulate', { scenario });
    setActionBanner(`Simulated ${scenario.replaceAll('_', ' ')} threat event.`);
  };

  const handleAcknowledge = async (eventId: string) => {
    await postAndSync(`/api/events/${encodeURIComponent(eventId)}/ack`);
  };

  const handleMitigate = async (eventId: string) => {
    await postAndSync(`/api/events/${encodeURIComponent(eventId)}/mitigate`);
  };

  const handleTogglePlaybook = async (playbookId: string, field: 'enabled' | 'autonomous') => {
    await postAndSync(`/api/playbooks/${encodeURIComponent(playbookId)}/toggle`, { field });
  };

  const handleRevertAction = async (actionId: string) => {
    await postAndSync(`/api/response/${encodeURIComponent(actionId)}/revert`);
  };

  const handleTrustChange = async (deviceId: string, trust: DeviceTrust) => {
    await postAndSync(`/api/devices/${encodeURIComponent(deviceId)}/trust`, { trust });
  };

  const handleBlockIndicator = async (indicator: string, reason: string) => {
    await postAndSync('/api/intel/block', { indicator, reason });
  };

  const handleUnblockIndicator = async (indicator: string) => {
    await postAndSync('/api/intel/unblock', { indicator });
  };

  const handleApplyHardeningFix = async (findingId: string) => {
    await postAndSync('/api/hardening/fix', { findingId });
    setActionBanner('Applied hardening remediation policy.');
  };

  const handleAddDevice = async (
    input: AddDeviceInput,
  ): Promise<{ ok: boolean; error?: string }> => {
    try {
      const resp = await fetch('/api/devices', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      });
      const data = await resp.json();
      if (!resp.ok) {
        return { ok: false, error: data.error || 'Failed to register device.' };
      }
      if (data && typeof data.posture === 'string') {
        setSiem(data as SiemSnapshot);
      }
      setActionBanner(`Registered device ${input.alias} (${input.ip}).`);
      return { ok: true };
    } catch {
      return { ok: false, error: 'Network error contacting /api/devices.' };
    }
  };

  const handleResetBaseline = async () => {
    await postAndSync('/api/reset');
    setActionBanner('Reset HomeSIEM telemetry to clean baseline.');
  };

  const handleMitigateAll = async () => {
    await postAndSync('/api/events/mitigate-all');
    setActionBanner('Mitigated open security events and blocked offending sources.');
  };

  const handleScanIp = async (
    targetIp: string,
  ): Promise<{ scan?: HostScanResult; error?: string }> => {
    try {
      const resp = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: targetIp }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        return { error: data.error || 'LAN port scan failed.' };
      }
      if (data.state && typeof data.state.posture === 'string') {
        setSiem(data.state as SiemSnapshot);
      }
      setActionBanner(`Scanned ${targetIp}: ${data.scan?.openPorts?.length ?? 0} open ports.`);
      return { scan: data.scan as HostScanResult };
    } catch {
      return { error: 'Network error contacting /api/scan.' };
    }
  };

  const handleAnalyzeWithAi = async (eventId: string) => {
    setAnalyzingId(eventId);
    setAiError(null);
    try {
      const resp = await fetch('/api/ai/triage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ eventId }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setAiError(data.error || 'AI incident analysis failed.');
        return;
      }
      if (data.state) {
        setSiem(data.state as SiemSnapshot);
      }
    } catch {
      setAiError('Unable to reach AI incident analysis service.');
    } finally {
      setAnalyzingId(null);
    }
  };

  const selectedEvent: SecurityEvent | null =
    selectedEventId ? siem.events.find((e) => e.id === selectedEventId) ?? null : null;
  const hardeningAudit = evaluateHardeningAudit(siem);

  const navItems: Array<{ id: NavTab; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'topology', label: 'Topology' },
    { id: 'intel', label: 'Threat Intel' },
    { id: 'playbooks', label: 'Playbooks' },
    { id: 'devices', label: 'Devices' },
  ];

  const kpis = [
    {
      label: 'Events / 24h',
      value: siem.counts.total24h,
      color: 'var(--siem-steel)',
      sub: `${siem.counts.critical} critical · ${siem.counts.high} high`,
    },
    {
      label: 'Open Incidents',
      value: siem.counts.open,
      color: siem.counts.open > 0 ? 'var(--siem-sand)' : 'var(--siem-mint)',
      sub: 'Awaiting review or containment',
    },
    {
      label: 'Auto-Mitigated',
      value: siem.counts.mitigated,
      color: 'var(--siem-mint)',
      sub: `${siem.blockedIndicators.length} active Gateway blocks`,
    },
    {
      label: 'Monitored Assets',
      value: siem.devices.length,
      color: 'var(--siem-lilac)',
      sub: `${siem.devices.filter((d) => d.trust === 'review').length} unrecognized · ${
        siem.devices.filter((d) => d.trust === 'quarantined').length
      } quarantined`,
    },
  ];

  return (
    <div className="min-h-screen" style={{ backgroundColor: 'var(--siem-bg)', color: 'var(--siem-text)' }}>
      {/* Top Bar Contract: 3 zones separated by gap-8 */}
      <header
        className="border-b px-4 py-3 sm:px-6"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
      >
        <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-8">
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('overview');
            }}
            className="text-lg font-bold tracking-tight whitespace-nowrap shrink-0"
            style={{ color: 'var(--siem-text)' }}
          >
            HomeSIEM
          </a>

          <nav aria-label="Primary navigation" className="hidden md:flex items-center gap-6">
            {navItems.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className="border-b-2 py-1 text-sm font-medium transition-colors whitespace-nowrap shrink-0"
                  style={{
                    borderColor: active ? 'var(--siem-mint)' : 'transparent',
                    color: active ? 'var(--siem-text)' : 'var(--siem-dim)',
                  }}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="shrink-0">
            <button
              type="button"
              onClick={() => void handleRunDefenseSweep()}
              className="rounded px-4 py-2 text-xs font-semibold transition-opacity hover:opacity-90 whitespace-nowrap shrink-0"
              style={{
                backgroundColor: 'var(--siem-mint)',
                color: 'var(--siem-bg)',
              }}
            >
              Run Defense Sweep
            </button>
          </div>
        </div>
      </header>

      {/* Mobile Nav Row */}
      <nav
        aria-label="Mobile navigation"
        className="grid md:hidden grid-cols-5 gap-1 border-b px-2 py-2"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
      >
        {navItems.map((item) => {
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveTab(item.id)}
              className="rounded px-1 py-1.5 text-center text-[11px] font-medium whitespace-nowrap truncate"
              style={{
                backgroundColor: active ? 'var(--siem-panel-hi)' : 'transparent',
                color: active ? 'var(--siem-mint)' : 'var(--siem-dim)',
              }}
            >
              {item.id === 'intel' ? 'Intel' : item.label}
            </button>
          );
        })}
      </nav>

      {/* Workspace Toolbar (controls belong here, not in Top Bar) */}
      <div
        className="border-b px-4 py-2.5 sm:px-6"
        style={{
          backgroundColor: 'var(--siem-bg)',
          borderColor: 'var(--siem-border)',
        }}
      >
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="attack-scenario-select" className="font-mono text-xs" style={{ color: 'var(--siem-dim)' }}>
              Defense Drill:
            </label>
            <select
              id="attack-scenario-select"
              value={selectedScenario}
              onChange={(e) => setSelectedScenario(e.target.value as AttackScenarioId)}
              className="rounded border px-2.5 py-1.5 font-mono text-xs focus:outline-none"
              style={{
                backgroundColor: 'var(--siem-panel)',
                borderColor: 'var(--siem-border)',
                color: 'var(--siem-text)',
              }}
            >
              <option value="ssh_bruteforce">SSH Brute Force (185.220.101.42)</option>
              <option value="dns_c2_beacon">DNS C2 Beacon (telemetry-cdn.xyz)</option>
              <option value="rogue_iot_scan">Rogue IoT Port Sweep (192.168.1.148)</option>
              <option value="smb_ransomware">SMB Ransomware Probe (Port 445)</option>
            </select>
            <button
              type="button"
              onClick={() => void handleSimulateScenario(selectedScenario)}
              className="rounded border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap"
              style={{
                borderColor: 'var(--siem-border-hi)',
                backgroundColor: 'var(--siem-panel)',
                color: 'var(--siem-sand)',
              }}
            >
              Simulate Threat
            </button>
            {actionBanner ? (
              <span className="font-mono text-xs" style={{ color: 'var(--siem-mint)' }}>
                {actionBanner}
              </span>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              className="flex items-center rounded border p-0.5"
              style={{
                backgroundColor: 'var(--siem-panel)',
                borderColor: 'var(--siem-border)',
              }}
            >
              <button
                type="button"
                onClick={() => setTheme('classic')}
                className="rounded px-2.5 py-1 font-mono text-xs whitespace-nowrap"
                style={{
                  backgroundColor: theme === 'classic' ? 'var(--siem-panel-hi)' : 'transparent',
                  color: theme === 'classic' ? 'var(--siem-mint)' : 'var(--siem-dim)',
                }}
              >
                Classic
              </button>
              <button
                type="button"
                onClick={() => setTheme('dusk')}
                className="rounded px-2.5 py-1 font-mono text-xs whitespace-nowrap"
                style={{
                  backgroundColor: theme === 'dusk' ? 'var(--siem-panel-hi)' : 'transparent',
                  color: theme === 'dusk' ? 'var(--siem-lilac)' : 'var(--siem-dim)',
                }}
              >
                Dusk
              </button>
            </div>

            <button
              type="button"
              onClick={() => void handleTogglePause()}
              className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-xs whitespace-nowrap"
              style={{
                borderColor: 'var(--siem-border)',
                backgroundColor: 'var(--siem-panel)',
                color: siem.paused ? 'var(--siem-sand)' : 'var(--siem-text)',
              }}
            >
              {siem.paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
              {siem.paused ? 'Resume' : 'Pause'}
            </button>

            <button
              type="button"
              onClick={() => void handleRefresh()}
              aria-label="Refresh telemetry"
              className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-xs whitespace-nowrap"
              style={{
                borderColor: 'var(--siem-border)',
                backgroundColor: 'var(--siem-panel)',
                color: 'var(--siem-dim)',
              }}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>

            <button
              type="button"
              onClick={() => setTerminalOpen((v) => !v)}
              aria-expanded={terminalOpen}
              className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-xs whitespace-nowrap"
              style={{
                borderColor: terminalOpen ? 'var(--siem-mint)' : 'var(--siem-border)',
                backgroundColor: 'var(--siem-panel)',
                color: terminalOpen ? 'var(--siem-mint)' : 'var(--siem-dim)',
              }}
            >
              <TerminalIcon className="h-3.5 w-3.5" />
              Terminal
            </button>

            <button
              type="button"
              onClick={() => setSetupOpen(true)}
              className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-xs whitespace-nowrap"
              style={{
                borderColor: 'var(--siem-border-hi)',
                backgroundColor: 'var(--siem-panel)',
                color: 'var(--siem-steel)',
              }}
            >
              <BookOpen className="h-3.5 w-3.5" />
              Deploy Guide
            </button>
          </div>
        </div>
      </div>

      {/* Main Content */}
      <main id="top" className="mx-auto max-w-[1440px] space-y-4 px-4 py-5 sm:px-6">
        <PostureShield
          posture={siem.posture}
          sensors={siem.sensors}
          clock={siem.clock}
          paused={siem.paused}
          hardeningScore={hardeningAudit.score}
          onOpenHardening={() => setActiveTab('devices')}
        />

        {/* KPI Strip */}
        <section aria-label="Key Security Metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {kpis.map((kpi) => (
            <div
              key={kpi.label}
              className="rounded-lg border p-4"
              style={{
                backgroundColor: 'var(--siem-panel)',
                borderColor: 'var(--siem-border)',
              }}
            >
              <div className="font-mono text-xs uppercase tracking-wider" style={{ color: 'var(--siem-dim)' }}>
                {kpi.label}
              </div>
              <div className="mt-1.5 font-mono text-2xl font-bold tabular-nums" style={{ color: kpi.color }}>
                {kpi.value}
              </div>
              <div className="mt-1 text-xs" style={{ color: 'var(--siem-dim)' }}>
                {kpi.sub}
              </div>
            </div>
          ))}
        </section>

        {activeTab === 'overview' ? (
          <>
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 items-stretch">
              <div className="lg:col-span-7">
                <EventVolumeChart history={siem.history} />
              </div>
              <div className="lg:col-span-5">
                <TriageBreakdown counts={siem.counts} />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
              <div className="lg:col-span-8">
                <EventsTable
                  events={siem.events}
                  compact
                  onSelectEvent={(evt) => setSelectedEventId(evt.id)}
                  onAcknowledge={(id) => void handleAcknowledge(id)}
                  onMitigate={(id) => void handleMitigate(id)}
                  onMitigateAll={() => void handleMitigateAll()}
                />
              </div>

              <section
                aria-label="Top Monitored Devices"
                className="lg:col-span-4 flex flex-col justify-between rounded-lg border p-4"
                style={{
                  backgroundColor: 'var(--siem-panel)',
                  borderColor: 'var(--siem-border)',
                }}
              >
                <div>
                  <div className="flex items-baseline justify-between border-b pb-3" style={{ borderColor: 'var(--siem-border)' }}>
                    <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
                      Device Posture
                    </h2>
                    <button
                      type="button"
                      onClick={() => setActiveTab('devices')}
                      className="font-mono text-xs hover:underline"
                      style={{ color: 'var(--siem-steel)' }}
                    >
                      View all ({siem.devices.length})
                    </button>
                  </div>

                  <ul className="mt-3 divide-y" style={{ borderColor: 'var(--siem-border)' }}>
                    {siem.devices.slice(0, 6).map((dev) => (
                      <li
                        key={dev.id}
                        className="flex items-center justify-between gap-2 py-2.5 font-mono text-xs"
                        style={{ borderColor: 'var(--siem-border)' }}
                      >
                        <div className="min-w-0">
                          <div className="truncate font-sans text-[13px] font-medium" style={{ color: 'var(--siem-text)' }}>
                            {dev.alias}
                          </div>
                          <div className="text-[11px] tabular-nums" style={{ color: 'var(--siem-dim)' }}>
                            {dev.ip} · {dev.zone}
                          </div>
                        </div>
                        <div className="text-right shrink-0">
                          <div
                            className="font-semibold uppercase"
                            style={{
                              color:
                                dev.trust === 'quarantined'
                                  ? 'var(--siem-rose)'
                                  : dev.trust === 'review'
                                    ? 'var(--siem-sand)'
                                    : 'var(--siem-mint)',
                            }}
                          >
                            {dev.trust}
                          </div>
                          <div className="text-[11px] tabular-nums" style={{ color: 'var(--siem-dim)' }}>
                            {dev.alertCount} alerts
                          </div>
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="mt-4 border-t pt-3" style={{ borderColor: 'var(--siem-border)' }}>
                  <button
                    type="button"
                    onClick={() => setActiveTab('topology')}
                    className="w-full rounded border py-2 text-xs font-semibold transition-colors"
                    style={{
                      borderColor: 'var(--siem-border-hi)',
                      backgroundColor: 'var(--siem-panel-hi)',
                      color: 'var(--siem-text)',
                    }}
                  >
                    Open Network Spiderweb
                  </button>
                </div>
              </section>
            </div>

            <HostHealthPanel health={siem.health} />
          </>
        ) : null}

        {activeTab === 'topology' ? (
          <NetworkTopologyCanvas
            devices={siem.devices}
            flows={siem.flows}
            paused={siem.paused}
            theme={theme}
            onTrustChange={(id, trust) => void handleTrustChange(id, trust)}
          />
        ) : null}

        {activeTab === 'intel' ? (
          <ThreatIntelView
            state={siem}
            onBlockIndicator={(ind, reason) => void handleBlockIndicator(ind, reason)}
            onUnblockIndicator={(ind) => void handleUnblockIndicator(ind)}
          />
        ) : null}

        {activeTab === 'playbooks' ? (
          <PlaybooksView
            state={siem}
            onTogglePlaybook={(id, field) => void handleTogglePlaybook(id, field)}
            onRevertAction={(id) => void handleRevertAction(id)}
            onUnblockIndicator={(ind) => void handleUnblockIndicator(ind)}
          />
        ) : null}

        {activeTab === 'devices' ? (
          <DevicesView
            state={siem}
            onTrustChange={(id, trust) => void handleTrustChange(id, trust)}
            onApplyFix={(findingId) => void handleApplyHardeningFix(findingId)}
            onAddDevice={handleAddDevice}
            onScanIp={handleScanIp}
          />
        ) : null}

        {terminalOpen ? (
          <TerminalConsole
            state={siem}
            onBlock={async (ind, kind) => {
              await handleBlockIndicator(ind, `SOC CLI ${kind} block`);
            }}
            onUnblock={handleUnblockIndicator}
            onQuarantine={async (id) => {
              await handleTrustChange(id, 'quarantined');
            }}
            onRelease={async (id) => {
              await handleTrustChange(id, 'trusted');
            }}
            onSimulate={handleSimulateScenario}
            onTogglePause={handleTogglePause}
          />
        ) : null}
      </main>

      <footer
        className="border-t px-4 py-3 sm:px-6"
        style={{ borderColor: 'var(--siem-border)', color: 'var(--siem-dim)' }}
      >
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
          <span>HomeSIEM Self-Hosted Defense Console</span>
          <span>Shortcuts: Space Pause/Resume · R Refresh · 1–5 Switch Views</span>
        </div>
      </footer>

      <EventDetailDrawer
        event={selectedEvent}
        analyzingId={analyzingId}
        aiError={aiError}
        onClose={() => {
          setSelectedEventId(null);
          setAiError(null);
        }}
        onAcknowledge={(id) => void handleAcknowledge(id)}
        onMitigate={(id) => void handleMitigate(id)}
        onAnalyzeWithAi={(id) => void handleAnalyzeWithAi(id)}
      />

      <SetupDeployModal
        open={setupOpen}
        onClose={() => setSetupOpen(false)}
        onIngestSuccess={() => setActionBanner('Live event ingested via /api/ingest.')}
        onResetBaseline={handleResetBaseline}
      />
    </div>
  );
}
