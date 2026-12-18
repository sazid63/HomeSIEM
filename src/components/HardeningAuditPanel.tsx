import { CheckCircle2, AlertTriangle, Download, Wrench } from 'lucide-react';
import {
  evaluateHardeningAudit,
  generateHardeningMarkdownReport,
} from '../engine/hardening.ts';
import type { SiemSnapshot } from '../types/siem.ts';

interface HardeningAuditPanelProps {
  state: SiemSnapshot;
  onApplyFix: (findingId: string) => void;
}

export function HardeningAuditPanel({ state, onApplyFix }: HardeningAuditPanelProps) {
  const report = evaluateHardeningAudit(state);
  const scoreColor =
    report.score >= 85
      ? 'var(--siem-mint)'
      : report.score >= 55
        ? 'var(--siem-sand)'
        : 'var(--siem-rose)';

  const handleDownloadAudit = () => {
    const markdown = generateHardeningMarkdownReport(state);
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `homesiem-audit-${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Home Network Hardening Audit"
      className="rounded-lg border p-4 sm:p-5"
      style={{
        backgroundColor: 'var(--siem-panel)',
        borderColor: 'var(--siem-border)',
      }}
    >
      <div
        className="flex flex-wrap items-center justify-between gap-4 border-b pb-4"
        style={{ borderColor: 'var(--siem-border)' }}
      >
        <div>
          <h2 className="text-base font-semibold" style={{ color: 'var(--siem-text)' }}>
            Home Network Hardening Audit
          </h2>
          <p className="mt-0.5 text-xs" style={{ color: 'var(--siem-dim)' }}>
            Automated security baseline across device trust, exposed ports, threat feeds, and response rules
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 font-mono">
          <button
            type="button"
            onClick={handleDownloadAudit}
            className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 text-xs whitespace-nowrap"
            style={{
              borderColor: 'var(--siem-border-hi)',
              backgroundColor: 'var(--siem-panel-hi)',
              color: 'var(--siem-steel)',
            }}
          >
            <Download className="h-3.5 w-3.5" />
            Export Audit (.md)
          </button>

          <div className="text-right">
            <div className="text-[11px] uppercase" style={{ color: 'var(--siem-dim)' }}>
              Baseline Score
            </div>
            <div className="text-xl font-bold tabular-nums" style={{ color: scoreColor }}>
              {report.score}% · {report.passedCount}/{report.totalChecks}
            </div>
          </div>
        </div>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-2">
        {report.findings.map((finding) => (
          <div
            key={finding.id}
            className="flex flex-col justify-between gap-3 rounded border p-3.5"
            style={{
              backgroundColor: 'var(--siem-panel-hi)',
              borderColor: finding.passed
                ? 'var(--siem-border)'
                : finding.severity === 'critical'
                  ? 'rgba(255, 135, 131, 0.4)'
                  : 'rgba(255, 202, 119, 0.35)',
            }}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex items-center gap-2 font-mono text-[11px]">
                  {finding.passed ? (
                    <CheckCircle2
                      className="h-3.5 w-3.5 shrink-0"
                      style={{ color: 'var(--siem-mint)' }}
                      aria-hidden="true"
                    />
                  ) : (
                    <AlertTriangle
                      className="h-3.5 w-3.5 shrink-0"
                      style={{
                        color:
                          finding.severity === 'critical'
                            ? 'var(--siem-rose)'
                            : 'var(--siem-sand)',
                      }}
                      aria-hidden="true"
                    />
                  )}
                  <span
                    className="font-semibold uppercase"
                    style={{
                      color: finding.passed
                        ? 'var(--siem-mint)'
                        : finding.severity === 'critical'
                          ? 'var(--siem-rose)'
                          : 'var(--siem-sand)',
                    }}
                  >
                    {finding.passed ? 'PASS' : `ACTION NEEDED · ${finding.severity}`}
                  </span>
                  <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                    ·
                  </span>
                  <span style={{ color: 'var(--siem-dim)' }}>{finding.category}</span>
                </div>
                <h3 className="mt-1 text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
                  {finding.title}
                </h3>
                <p className="mt-1 text-xs leading-relaxed" style={{ color: 'var(--siem-dim)' }}>
                  {finding.detail}
                </p>
              </div>
            </div>

            {!finding.passed && finding.actionLabel ? (
              <div className="flex justify-end border-t pt-2.5" style={{ borderColor: 'var(--siem-border)' }}>
                <button
                  type="button"
                  onClick={() => onApplyFix(finding.id)}
                  className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-xs font-semibold transition-opacity hover:opacity-90 whitespace-nowrap"
                  style={{
                    borderColor: 'var(--siem-mint)',
                    color: 'var(--siem-bg)',
                    backgroundColor: 'var(--siem-mint)',
                  }}
                >
                  <Wrench className="h-3 w-3" aria-hidden="true" />
                  {finding.actionLabel}
                </button>
              </div>
            ) : null}
          </div>
        ))}
      </div>
    </section>
  );
}
