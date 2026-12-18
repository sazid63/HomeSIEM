import { useState } from 'react';
import { Check, Copy, Download, RotateCcw, ShieldOff } from 'lucide-react';
import { generateFirewallExport } from '../engine/hardening.ts';
import type { FirewallPlatform, SiemSnapshot } from '../types/siem.ts';

interface PlaybooksViewProps {
  state: SiemSnapshot;
  onTogglePlaybook: (playbookId: string, field: 'enabled' | 'autonomous') => void;
  onRevertAction: (actionId: string) => void;
  onUnblockIndicator: (indicator: string) => void;
}

const FW_PLATFORMS: Array<{ id: FirewallPlatform; label: string; filename: string }> = [
  { id: 'opnsense', label: 'OPNsense (pfctl)', filename: 'homesiem-opnsense.pf' },
  { id: 'nftables', label: 'Linux (nftables)', filename: 'homesiem-nftables.conf' },
  { id: 'pihole', label: 'Pi-hole (DNS)', filename: '99-homesiem-sinkhole.conf' },
  { id: 'windows', label: 'Windows Firewall', filename: 'homesiem-windows-fw.ps1' },
];

export function PlaybooksView({
  state,
  onTogglePlaybook,
  onRevertAction,
  onUnblockIndicator,
}: PlaybooksViewProps) {
  const { playbooks, responseLog, blockedIndicators } = state;
  const [platform, setPlatform] = useState<FirewallPlatform>('opnsense');
  const [copiedRules, setCopiedRules] = useState(false);

  const exportedRules = generateFirewallExport(state, platform);
  const currentMeta = FW_PLATFORMS.find((p) => p.id === platform) ?? FW_PLATFORMS[0];

  const handleCopyRules = async () => {
    try {
      await navigator.clipboard.writeText(exportedRules);
      setCopiedRules(true);
      window.setTimeout(() => setCopiedRules(false), 1800);
    } catch {
      // Clipboard may be unavailable in headless contexts
    }
  };

  const handleDownloadRules = () => {
    const blob = new Blob([exportedRules], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = currentMeta.filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <section aria-label="Automated Incident Response Playbooks">
        <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold" style={{ color: 'var(--siem-text)' }}>
              Automated Incident Response Playbooks
            </h2>
            <p className="text-xs" style={{ color: 'var(--siem-dim)' }}>
              Configure autonomous containment rules vs operator-approval execution across OPNsense and Pi-hole
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums" style={{ color: 'var(--siem-mint)' }}>
            {playbooks.filter((p) => p.enabled && p.autonomous).length} Autonomous ·{' '}
            {playbooks.filter((p) => p.enabled).length}/{playbooks.length} Enabled
          </span>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {playbooks.map((pb) => (
            <article
              key={pb.id}
              className="flex flex-col justify-between rounded-lg border p-4"
              style={{
                backgroundColor: 'var(--siem-panel)',
                borderColor: 'var(--siem-border)',
              }}
            >
              <div>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2 font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                      <span>{pb.mitreCoverage.join(' · ')}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">{pb.triggerCount} executions</span>
                    </div>
                    <h3 className="mt-1 text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
                      {pb.name}
                    </h3>
                  </div>

                  <button
                    type="button"
                    role="switch"
                    aria-checked={pb.enabled}
                    aria-label={`Enable ${pb.name}`}
                    onClick={() => onTogglePlaybook(pb.id, 'enabled')}
                    className="rounded border px-2.5 py-1 font-mono text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
                    style={{
                      borderColor: pb.enabled ? 'var(--siem-mint)' : 'var(--siem-border)',
                      color: pb.enabled ? 'var(--siem-mint)' : 'var(--siem-dim)',
                      backgroundColor: pb.enabled ? 'rgba(88, 235, 193, 0.08)' : 'transparent',
                    }}
                  >
                    {pb.enabled ? 'ENABLED' : 'DISABLED'}
                  </button>
                </div>

                <p className="mt-2 text-xs leading-relaxed" style={{ color: 'var(--siem-dim)' }}>
                  {pb.description}
                </p>

                <div
                  className="mt-3 rounded border px-3 py-2 font-mono text-[11px]"
                  style={{
                    backgroundColor: 'var(--siem-panel-hi)',
                    borderColor: 'var(--siem-border)',
                    color: 'var(--siem-steel)',
                  }}
                >
                  Trigger: {pb.triggerCondition}
                </div>
              </div>

              <div
                className="mt-4 flex items-center justify-between border-t pt-3"
                style={{ borderColor: 'var(--siem-border)' }}
              >
                <span className="font-mono text-xs" style={{ color: 'var(--siem-dim)' }}>
                  Action: <strong style={{ color: 'var(--siem-text)' }}>{pb.actionLabel}</strong>
                </span>

                <button
                  type="button"
                  role="switch"
                  aria-checked={pb.autonomous}
                  aria-label={`Toggle autonomous execution for ${pb.name}`}
                  onClick={() => onTogglePlaybook(pb.id, 'autonomous')}
                  className="rounded border px-2.5 py-1 font-mono text-xs font-medium transition-colors whitespace-nowrap"
                  style={{
                    borderColor: pb.autonomous ? 'var(--siem-steel)' : 'var(--siem-sand)',
                    color: pb.autonomous ? 'var(--siem-steel)' : 'var(--siem-sand)',
                  }}
                >
                  {pb.autonomous ? 'Mode: Autonomous' : 'Mode: Approval Required'}
                </button>
              </div>
            </article>
          ))}
        </div>
      </section>

      <section
        aria-label="Firewall and DNS Blocklist Exporter"
        className="rounded-lg border p-4 sm:p-5"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b pb-3"
          style={{ borderColor: 'var(--siem-border)' }}
        >
          <div>
            <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
              Firewall & DNS Blocklist Exporter
            </h2>
            <p className="text-xs" style={{ color: 'var(--siem-dim)' }}>
              Export ready-to-apply firewall rules and DNS sinkholes for your router or host firewall from active blocks
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              className="flex flex-wrap items-center gap-1 rounded border p-0.5"
              style={{
                backgroundColor: 'var(--siem-panel-hi)',
                borderColor: 'var(--siem-border)',
              }}
            >
              {FW_PLATFORMS.map((fw) => (
                <button
                  key={fw.id}
                  type="button"
                  onClick={() => setPlatform(fw.id)}
                  className="rounded px-2.5 py-1 font-mono text-xs font-medium transition-colors whitespace-nowrap"
                  style={{
                    backgroundColor: platform === fw.id ? 'var(--siem-panel)' : 'transparent',
                    color: platform === fw.id ? 'var(--siem-mint)' : 'var(--siem-dim)',
                  }}
                >
                  {fw.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => void handleCopyRules()}
              className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-xs whitespace-nowrap"
              style={{
                borderColor: 'var(--siem-border-hi)',
                backgroundColor: 'var(--siem-panel-hi)',
                color: 'var(--siem-mint)',
              }}
            >
              {copiedRules ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedRules ? 'Copied' : 'Copy Rules'}
            </button>

            <button
              type="button"
              onClick={handleDownloadRules}
              className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-xs whitespace-nowrap"
              style={{
                borderColor: 'var(--siem-border-hi)',
                backgroundColor: 'var(--siem-panel-hi)',
                color: 'var(--siem-steel)',
              }}
            >
              <Download className="h-3.5 w-3.5" />
              Download File
            </button>
          </div>
        </div>

        <pre
          className="siem-scroll mt-3 max-h-60 overflow-auto rounded border p-3.5 font-mono text-xs leading-relaxed"
          style={{
            backgroundColor: 'var(--siem-bg)',
            borderColor: 'var(--siem-border)',
            color: 'var(--siem-steel)',
          }}
        >
          {exportedRules}
        </pre>
      </section>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section
          aria-label="Active Gateway Blocklist"
          className="lg:col-span-5 rounded-lg border"
          style={{
            backgroundColor: 'var(--siem-panel)',
            borderColor: 'var(--siem-border)',
          }}
        >
          <div className="border-b p-4" style={{ borderColor: 'var(--siem-border)' }}>
            <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
              Active Gateway Blocklist & Sinkholes
            </h2>
            <p className="text-xs" style={{ color: 'var(--siem-dim)' }}>
              {blockedIndicators.length} enforced rules on OPNsense & Pi-hole
            </p>
          </div>

          {blockedIndicators.length === 0 ? (
            <p className="p-6 text-center text-xs" style={{ color: 'var(--siem-dim)' }}>
              No active IP blocks or domain sinkholes enforced.
            </p>
          ) : (
            <ul className="divide-y" style={{ borderColor: 'var(--siem-border)' }}>
              {blockedIndicators.map((blk) => (
                <li
                  key={blk.id}
                  className="flex items-center justify-between gap-3 px-4 py-3"
                  style={{ borderColor: 'var(--siem-border)' }}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 font-mono text-xs">
                      <span className="font-semibold" style={{ color: 'var(--siem-rose)' }}>
                        {blk.indicator}
                      </span>
                      <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                        ·
                      </span>
                      <span className="uppercase" style={{ color: 'var(--siem-dim)' }}>
                        {blk.kind} · {blk.source}
                      </span>
                    </div>
                    <p className="mt-0.5 truncate text-xs" style={{ color: 'var(--siem-dim)' }}>
                      {blk.reason}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onUnblockIndicator(blk.indicator)}
                    aria-label={`Remove block for ${blk.indicator}`}
                    className="inline-flex items-center gap-1 rounded border px-2.5 py-1 font-mono text-[11px] whitespace-nowrap shrink-0"
                    style={{
                      borderColor: 'var(--siem-border)',
                      color: 'var(--siem-dim)',
                    }}
                  >
                    <ShieldOff className="h-3 w-3" />
                    Unblock
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section
          aria-label="Incident Response Audit Log"
          className="lg:col-span-7 rounded-lg border"
          style={{
            backgroundColor: 'var(--siem-panel)',
            borderColor: 'var(--siem-border)',
          }}
        >
          <div className="border-b p-4" style={{ borderColor: 'var(--siem-border)' }}>
            <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
              Incident Response Audit Log
            </h2>
            <p className="text-xs" style={{ color: 'var(--siem-dim)' }}>
              Immutable execution ledger with exact firewall/ACL commands and one-click rollback
            </p>
          </div>

          <div className="divide-y" style={{ borderColor: 'var(--siem-border)' }}>
            {responseLog.slice(0, 10).map((entry) => (
              <div
                key={entry.id}
                className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                style={{ borderColor: 'var(--siem-border)' }}
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                    <span
                      className="font-semibold"
                      style={{
                        color:
                          entry.status === 'reverted'
                            ? 'var(--siem-dim)'
                            : entry.automated
                              ? 'var(--siem-mint)'
                              : 'var(--siem-steel)',
                      }}
                    >
                      {entry.actionType}
                    </span>
                    <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                      ·
                    </span>
                    <span className="font-semibold" style={{ color: 'var(--siem-text)' }}>
                      {entry.target}
                    </span>
                    <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                      ·
                    </span>
                    <span style={{ color: 'var(--siem-dim)' }}>
                      {entry.automated ? 'Automated' : 'Manual'} · {entry.status.toUpperCase()}
                    </span>
                  </div>
                  <p className="mt-1 truncate font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                    $ {entry.commandExecuted}
                  </p>
                </div>

                {entry.status === 'active' &&
                (entry.actionType === 'BLOCK_IP' ||
                  entry.actionType === 'SINKHOLE_DOMAIN' ||
                  entry.actionType === 'QUARANTINE_DEVICE') ? (
                  <button
                    type="button"
                    onClick={() => onRevertAction(entry.id)}
                    aria-label={`Revert action for ${entry.target}`}
                    className="inline-flex items-center gap-1 rounded border px-2.5 py-1 font-mono text-[11px] whitespace-nowrap shrink-0"
                    style={{
                      borderColor: 'var(--siem-border)',
                      color: 'var(--siem-sand)',
                    }}
                  >
                    <RotateCcw className="h-3 w-3" />
                    Revert
                  </button>
                ) : null}
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}

