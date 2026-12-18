import { useEffect, useState } from 'react';
import { X, ShieldAlert, Sparkles, CheckCircle2, Search, Code2 } from 'lucide-react';
import type { IocLookupResult, SecurityEvent } from '../types/siem.ts';

interface EventDetailDrawerProps {
  event: SecurityEvent | null;
  analyzingId: string | null;
  aiError: string | null;
  onClose: () => void;
  onAcknowledge: (eventId: string) => void;
  onMitigate: (eventId: string) => void;
  onAnalyzeWithAi: (eventId: string) => void;
}

export function EventDetailDrawer({
  event,
  analyzingId,
  aiError,
  onClose,
  onAcknowledge,
  onMitigate,
  onAnalyzeWithAi,
}: EventDetailDrawerProps) {
  const [iocLookup, setIocLookup] = useState<IocLookupResult | null>(null);
  const [iocLoading, setIocLoading] = useState(false);
  const [showRawEve, setShowRawEve] = useState(false);

  useEffect(() => {
    setIocLookup(null);
    setShowRawEve(false);
  }, [event?.id]);

  if (!event) return null;

  const isAnalyzing = analyzingId === event.id;
  const sevColor =
    event.severity === 'critical'
      ? 'var(--siem-rose)'
      : event.severity === 'high'
        ? 'var(--siem-clay)'
        : event.severity === 'medium'
          ? 'var(--siem-sand)'
          : 'var(--siem-steel)';

  const handleCheckIoc = async () => {
    setIocLoading(true);
    try {
      const resp = await fetch('/api/intel/lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: event.iocMatch || event.sourceIp }),
      });
      if (resp.ok) {
        setIocLookup((await resp.json()) as IocLookupResult);
      }
    } catch {
      // Ignore transient network errors
    } finally {
      setIocLoading(false);
    }
  };

  const evePayload = JSON.stringify(
    {
      timestamp: event.timestamp,
      event_type: 'alert',
      src_ip: event.sourceIp,
      dest_host: event.targetAlias,
      dest_port: event.port,
      proto: event.protocol,
      alert: {
        signature: event.rule,
        category: event.category,
        mitre_id: event.mitreId,
        severity: event.severity,
        action: event.status === 'mitigated' ? 'blocked' : 'allowed',
      },
    },
    null,
    2,
  );

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Inspect incident ${event.rule}`}
      className="fixed inset-0 z-50 flex justify-end bg-black/60"
      onClick={onClose}
    >
      <div
        className="siem-scroll h-full w-full max-w-xl overflow-y-auto border-l p-6"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b pb-4" style={{ borderColor: 'var(--siem-border)' }}>
          <div>
            <div className="flex items-center gap-2 font-mono text-xs">
              <span className="font-semibold uppercase" style={{ color: sevColor }}>
                {event.severity}
              </span>
              <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                ·
              </span>
              <span style={{ color: 'var(--siem-dim)' }}>{event.mitreId}</span>
              <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                ·
              </span>
              <span className="uppercase" style={{ color: 'var(--siem-mint)' }}>
                {event.status}
              </span>
            </div>
            <h2 className="mt-1.5 text-lg font-semibold" style={{ color: 'var(--siem-text)' }}>
              {event.rule}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close incident inspector"
            className="rounded border p-2 transition-colors hover:opacity-80"
            style={{
              borderColor: 'var(--siem-border)',
              color: 'var(--siem-dim)',
            }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <dl className="mt-5 grid grid-cols-2 gap-3 rounded border p-3.5 font-mono text-xs" style={{ backgroundColor: 'var(--siem-panel-hi)', borderColor: 'var(--siem-border)' }}>
          <div>
            <dt style={{ color: 'var(--siem-dim)' }}>Source Address</dt>
            <dd className="mt-0.5 font-semibold tabular-nums" style={{ color: 'var(--siem-text)' }}>
              {event.sourceIp}
            </dd>
          </div>
          <div>
            <dt style={{ color: 'var(--siem-dim)' }}>Target Asset</dt>
            <dd className="mt-0.5 font-semibold" style={{ color: 'var(--siem-text)' }}>
              {event.targetAlias}
            </dd>
          </div>
          <div>
            <dt style={{ color: 'var(--siem-dim)' }}>Protocol / Port</dt>
            <dd className="mt-0.5 tabular-nums" style={{ color: 'var(--siem-steel)' }}>
              {event.protocol} / {event.port}
            </dd>
          </div>
          <div>
            <dt style={{ color: 'var(--siem-dim)' }}>Timestamp</dt>
            <dd className="mt-0.5 tabular-nums" style={{ color: 'var(--siem-text)' }}>
              {event.clock} UTC
            </dd>
          </div>
        </dl>

        <div className="mt-5">
          <h3 className="font-mono text-xs uppercase tracking-wider" style={{ color: 'var(--siem-dim)' }}>
            Telemetry Evidence
          </h3>
          <p className="mt-1.5 text-sm leading-relaxed" style={{ color: 'var(--siem-text)' }}>
            {event.detail}
          </p>
          {event.iocMatch ? (
            <p className="mt-2 font-mono text-xs" style={{ color: 'var(--siem-sand)' }}>
              Correlated Threat Indicator: {event.iocMatch}
            </p>
          ) : null}
          {event.playbookTriggered ? (
            <p className="mt-1 font-mono text-xs" style={{ color: 'var(--siem-mint)' }}>
              Playbook Executed: {event.playbookTriggered}
            </p>
          ) : null}
        </div>

        <div className="mt-6 flex flex-wrap gap-2 border-y py-4" style={{ borderColor: 'var(--siem-border)' }}>
          {event.status === 'open' ? (
            <>
              <button
                type="button"
                onClick={() => onMitigate(event.id)}
                className="inline-flex items-center gap-2 rounded border px-3.5 py-2 text-xs font-semibold whitespace-nowrap"
                style={{
                  borderColor: 'var(--siem-rose)',
                  color: 'var(--siem-rose)',
                  backgroundColor: 'rgba(255, 135, 131, 0.1)',
                }}
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                Contain & Block Source
              </button>
              <button
                type="button"
                onClick={() => onAcknowledge(event.id)}
                className="inline-flex items-center gap-2 rounded border px-3.5 py-2 text-xs font-semibold whitespace-nowrap"
                style={{
                  borderColor: 'var(--siem-border-hi)',
                  color: 'var(--siem-text)',
                  backgroundColor: 'var(--siem-panel-hi)',
                }}
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                Acknowledge
              </button>
            </>
          ) : null}

          <button
            type="button"
            disabled={iocLoading}
            onClick={() => void handleCheckIoc()}
            className="inline-flex items-center gap-1.5 rounded border px-3.5 py-2 text-xs font-semibold whitespace-nowrap disabled:opacity-50"
            style={{
              borderColor: 'var(--siem-border-hi)',
              color: 'var(--siem-steel)',
              backgroundColor: 'var(--siem-panel-hi)',
            }}
          >
            <Search className="h-3.5 w-3.5" />
            {iocLoading ? 'Checking IOC...' : 'Check IOC Reputation'}
          </button>

          <button
            type="button"
            disabled={isAnalyzing}
            onClick={() => onAnalyzeWithAi(event.id)}
            className="inline-flex items-center gap-2 rounded border px-3.5 py-2 text-xs font-semibold whitespace-nowrap disabled:opacity-50"
            style={{
              borderColor: 'var(--siem-mint)',
              color: 'var(--siem-bg)',
              backgroundColor: 'var(--siem-mint)',
            }}
          >
            <Sparkles className="h-3.5 w-3.5" />
            {isAnalyzing ? 'Analyzing Incident...' : 'Analyze with AI'}
          </button>

          <button
            type="button"
            onClick={() => setShowRawEve((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded border px-3 py-2 font-mono text-xs whitespace-nowrap"
            style={{
              borderColor: 'var(--siem-border)',
              color: 'var(--siem-dim)',
            }}
          >
            <Code2 className="h-3.5 w-3.5" />
            {showRawEve ? 'Hide EVE JSON' : 'EVE JSON'}
          </button>
        </div>

        {showRawEve ? (
          <pre
            className="mt-4 overflow-x-auto rounded border p-3 font-mono text-[11px] leading-relaxed"
            style={{
              backgroundColor: 'var(--siem-bg)',
              borderColor: 'var(--siem-border)',
              color: 'var(--siem-steel)',
            }}
          >
            {evePayload}
          </pre>
        ) : null}

        {iocLookup ? (
          <section
            aria-label="IOC Reputation Result"
            className="mt-4 rounded border p-3.5"
            style={{
              backgroundColor: 'var(--siem-panel-hi)',
              borderColor: 'var(--siem-border)',
            }}
          >
            <div className="flex items-center justify-between font-mono text-xs">
              <span
                className="font-semibold uppercase"
                style={{
                  color:
                    iocLookup.verdict === 'malicious'
                      ? 'var(--siem-rose)'
                      : iocLookup.verdict === 'suspicious'
                        ? 'var(--siem-sand)'
                        : 'var(--siem-mint)',
                }}
              >
                Reputation: {iocLookup.verdict} · Risk {iocLookup.riskScore}/100
              </span>
              <span style={{ color: 'var(--siem-dim)' }}>{iocLookup.query}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed" style={{ color: 'var(--siem-dim)' }}>
              {iocLookup.guidance}
            </p>
          </section>
        ) : null}

        {aiError ? (
          <div
            role="alert"
            className="mt-4 rounded border p-3 text-xs"
            style={{
              borderColor: 'rgba(255, 135, 131, 0.45)',
              backgroundColor: 'rgba(255, 135, 131, 0.08)',
              color: 'var(--siem-rose)',
            }}
          >
            {aiError}
          </div>
        ) : null}

        {event.aiAnalysis ? (
          <section
            aria-label="AI Incident Triage Report"
            className="mt-5 rounded border p-4"
            style={{
              backgroundColor: 'var(--siem-panel-hi)',
              borderColor: 'var(--siem-border)',
            }}
          >
            <div className="flex items-center justify-between font-mono text-xs">
              <span className="font-semibold" style={{ color: 'var(--siem-mint)' }}>
                SOC Analyst Triage
              </span>
              <span className="tabular-nums" style={{ color: 'var(--siem-dim)' }}>
                {event.aiAnalysis.mitreTechnique} · {event.aiAnalysis.confidence}% confidence
              </span>
            </div>
            <p className="mt-2 text-sm leading-relaxed" style={{ color: 'var(--siem-text)' }}>
              {event.aiAnalysis.summary}
            </p>
            <p className="mt-2 text-xs leading-relaxed" style={{ color: 'var(--siem-dim)' }}>
              Exposure Assessment: {event.aiAnalysis.riskAssessment}
            </p>
            <h4 className="mt-3 font-mono text-xs uppercase tracking-wider" style={{ color: 'var(--siem-steel)' }}>
              Recommended Actions
            </h4>
            <ul className="mt-1.5 space-y-1 text-xs" style={{ color: 'var(--siem-text)' }}>
              {event.aiAnalysis.recommendedActions.map((act, idx) => (
                <li key={idx} className="flex gap-2">
                  <span className="font-mono" style={{ color: 'var(--siem-mint)' }}>
                    {idx + 1}.
                  </span>
                  <span>{act}</span>
                </li>
              ))}
            </ul>
          </section>
        ) : null}
      </div>
    </div>
  );
}
