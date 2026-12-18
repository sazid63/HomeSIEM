import { useState } from 'react';
import { Search, ShieldBan, ShieldCheck } from 'lucide-react';
import { computeMitreCoverage } from '../engine/hardening.ts';
import type { IocLookupResult, SiemSnapshot } from '../types/siem.ts';

interface ThreatIntelViewProps {
  state: SiemSnapshot;
  onBlockIndicator: (indicator: string, reason: string) => void;
  onUnblockIndicator: (indicator: string) => void;
}

export function ThreatIntelView({
  state,
  onBlockIndicator,
  onUnblockIndicator,
}: ThreatIntelViewProps) {
  const { threatFeed } = state;
  const mitreCoverage = computeMitreCoverage(state);
  const [query, setQuery] = useState('185.220.101.42');
  const [lookupResult, setLookupResult] = useState<IocLookupResult | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [typeFilter, setTypeFilter] = useState<'all' | 'ip' | 'domain' | 'cve' | 'hash'>('all');

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = query.trim();
    if (!trimmed) {
      setLookupError('Enter an IPv4 address, domain, SHA-256 hash, or CVE identifier.');
      return;
    }
    setLoading(true);
    setLookupError(null);
    try {
      const resp = await fetch('/api/intel/lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: trimmed }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setLookupError(data.error || 'IOC lookup failed.');
        return;
      }
      setLookupResult(data as IocLookupResult);
    } catch {
      setLookupError('Network error reaching threat intelligence service.');
    } finally {
      setLoading(false);
    }
  };

  const filteredFeed = threatFeed.filter(
    (item) => typeFilter === 'all' || item.type === typeFilter,
  );

  return (
    <div className="space-y-4">
      <section
        aria-label="Real-Time IOC Lookup"
        className="rounded-lg border p-4 sm:p-5"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
      >
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <h2 className="text-base font-semibold" style={{ color: 'var(--siem-text)' }}>
              Real-Time Threat Intelligence Lookup
            </h2>
            <p className="mt-1 text-xs" style={{ color: 'var(--siem-dim)' }}>
              Correlate IPv4 addresses, C2 domains, SHA-256 hashes, or CVEs against ThreatFox, AbuseIPDB, Shodan InternetDB, and Google DNS.
            </p>
          </div>

          <form onSubmit={handleLookup} className="flex w-full max-w-xl gap-2">
            <div className="relative flex-1">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2"
                style={{ color: 'var(--siem-dim)' }}
                aria-hidden="true"
              />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                aria-label="Threat indicator lookup query"
                placeholder="e.g. 185.220.101.42 or c2-update.telemetry-cdn.xyz"
                className="w-full rounded border py-2 pl-9 pr-3 font-mono text-xs focus:outline-none"
                style={{
                  backgroundColor: 'var(--siem-panel-hi)',
                  borderColor: 'var(--siem-border)',
                  color: 'var(--siem-text)',
                }}
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="rounded px-4 py-2 text-xs font-semibold transition-opacity disabled:opacity-50 whitespace-nowrap shrink-0"
              style={{
                backgroundColor: 'var(--siem-mint)',
                color: 'var(--siem-bg)',
              }}
            >
              {loading ? 'Checking...' : 'Inspect IOC'}
            </button>
          </form>
        </div>

        {lookupError ? (
          <div
            role="alert"
            className="mt-4 rounded border p-3 text-xs"
            style={{
              borderColor: 'rgba(255, 135, 131, 0.45)',
              color: 'var(--siem-rose)',
            }}
          >
            {lookupError}
          </div>
        ) : null}

        {lookupResult ? (
          <div
            className="mt-4 rounded border p-4"
            style={{
              backgroundColor: 'var(--siem-panel-hi)',
              borderColor: 'var(--siem-border)',
            }}
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-3 font-mono text-xs">
                <span
                  className="font-semibold uppercase"
                  style={{
                    color:
                      lookupResult.verdict === 'malicious'
                        ? 'var(--siem-rose)'
                        : lookupResult.verdict === 'suspicious'
                          ? 'var(--siem-sand)'
                          : 'var(--siem-mint)',
                  }}
                >
                  VERDICT: {lookupResult.verdict}
                </span>
                <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                  ·
                </span>
                <span className="tabular-nums" style={{ color: 'var(--siem-text)' }}>
                  {lookupResult.query}
                </span>
                <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                  ·
                </span>
                <span className="tabular-nums" style={{ color: 'var(--siem-dim)' }}>
                  Risk {lookupResult.riskScore}/100
                </span>
                <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                  ·
                </span>
                <span className="tabular-nums" style={{ color: 'var(--siem-dim)' }}>
                  {lookupResult.relatedEventCount} local event hits
                </span>
              </div>

              {(lookupResult.detectedType === 'ip' || lookupResult.detectedType === 'domain') &&
              lookupResult.verdict !== 'invalid' ? (
                lookupResult.blocked ? (
                  <button
                    type="button"
                    onClick={() => onUnblockIndicator(lookupResult.query)}
                    className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 text-xs font-semibold whitespace-nowrap"
                    style={{
                      borderColor: 'var(--siem-border-hi)',
                      color: 'var(--siem-text)',
                    }}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Remove Gateway Block
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() =>
                      onBlockIndicator(
                        lookupResult.query,
                        lookupResult.indicator?.threatFamily || 'Operator IOC enforcement',
                      )
                    }
                    className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 text-xs font-semibold whitespace-nowrap"
                    style={{
                      borderColor: 'var(--siem-rose)',
                      color: 'var(--siem-rose)',
                      backgroundColor: 'rgba(255, 135, 131, 0.1)',
                    }}
                  >
                    <ShieldBan className="h-3.5 w-3.5" />
                    Block at Gateway
                  </button>
                )
              ) : null}
            </div>

            <p className="mt-2 text-xs leading-relaxed" style={{ color: 'var(--siem-dim)' }}>
              {lookupResult.guidance}
            </p>
            {lookupResult.liveSourcesChecked.length > 0 ? (
              <p className="mt-1.5 font-mono text-[11px]" style={{ color: 'var(--siem-steel)' }}>
                Sources Checked: {lookupResult.liveSourcesChecked.join(' · ')}
              </p>
            ) : null}
          </div>
        ) : null}
      </section>

      <section
        aria-label="MITRE ATT&CK Defense Coverage"
        className="rounded-lg border p-4 sm:p-5"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
      >
        <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
              MITRE ATT&CK Defense Coverage
            </h2>
            <p className="text-xs" style={{ color: 'var(--siem-dim)' }}>
              Active playbook protection and live telemetry detections mapped to ATT&CK tactics
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums" style={{ color: 'var(--siem-mint)' }}>
            {mitreCoverage.filter((m) => m.coveredByPlaybook).length}/{mitreCoverage.length} Tactics Covered
          </span>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {mitreCoverage.map((tactic) => (
            <div
              key={tactic.tacticId}
              className="rounded border p-3"
              style={{
                backgroundColor: 'var(--siem-panel-hi)',
                borderColor: 'var(--siem-border)',
              }}
            >
              <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                <span style={{ color: 'var(--siem-steel)' }}>{tactic.tacticId}</span>
                <span
                  className="font-semibold uppercase"
                  style={{
                    color: tactic.coveredByPlaybook ? 'var(--siem-mint)' : 'var(--siem-sand)',
                  }}
                >
                  {tactic.coveredByPlaybook ? 'Protected' : 'Monitor Only'}
                </span>
              </div>
              <div className="mt-1 text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
                {tactic.name}
              </div>
              <div className="mt-1.5 flex items-center justify-between font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                <span>{tactic.techniques.join(' · ')}</span>
                <span className="tabular-nums" style={{ color: 'var(--siem-text)' }}>
                  {tactic.detectedCount} hits
                </span>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section
        aria-label="Curated Threat Intelligence Feed"
        className="rounded-lg border"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b p-4"
          style={{ borderColor: 'var(--siem-border)' }}
        >
          <div>
            <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
              Active Threat Intelligence Feed
            </h2>
            <p className="text-xs" style={{ color: 'var(--siem-dim)' }}>
              Synchronized indicators from ThreatFox, AbuseIPDB, Spamhaus DROP, and CISA KEV
            </p>
          </div>

          <div
            className="flex items-center gap-1 rounded border p-0.5"
            style={{
              backgroundColor: 'var(--siem-panel-hi)',
              borderColor: 'var(--siem-border)',
            }}
          >
            {(['all', 'ip', 'domain', 'cve', 'hash'] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTypeFilter(t)}
                className="rounded px-2.5 py-1 text-xs font-medium uppercase transition-colors whitespace-nowrap"
                style={{
                  backgroundColor: typeFilter === t ? 'var(--siem-panel)' : 'transparent',
                  color: typeFilter === t ? 'var(--siem-mint)' : 'var(--siem-dim)',
                }}
              >
                {t}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left font-mono text-xs">
            <thead>
              <tr
                className="border-b text-[11px] uppercase tracking-wider"
                style={{ borderColor: 'var(--siem-border)', color: 'var(--siem-dim)' }}
              >
                <th className="py-2.5 pl-4 pr-3 font-medium">Indicator</th>
                <th className="px-3 py-2.5 font-medium">Threat Family</th>
                <th className="px-3 py-2.5 font-medium">MITRE</th>
                <th className="px-3 py-2.5 font-medium">Confidence</th>
                <th className="px-3 py-2.5 font-medium">Source</th>
                <th className="py-2.5 pl-3 pr-4 text-right font-medium">Enforcement</th>
              </tr>
            </thead>
            <tbody>
              {filteredFeed.map((item) => (
                <tr
                  key={item.id}
                  className="border-b transition-colors hover:bg-white/[0.02]"
                  style={{ borderColor: 'var(--siem-border)' }}
                >
                  <td className="max-w-[220px] truncate py-3 pl-4 pr-3 font-semibold" style={{ color: 'var(--siem-text)' }}>
                    {item.indicator}
                    <div className="mt-0.5 text-[11px] font-normal uppercase" style={{ color: 'var(--siem-dim)' }}>
                      {item.type} {item.country ? `· ${item.country}` : ''}
                    </div>
                  </td>
                  <td className="max-w-[280px] px-3 py-3 font-sans">
                    <div className="text-[13px] font-medium" style={{ color: 'var(--siem-text)' }}>
                      {item.threatFamily}
                    </div>
                    <div className="mt-0.5 truncate text-xs" style={{ color: 'var(--siem-dim)' }}>
                      {item.description}
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-3 py-3" style={{ color: 'var(--siem-steel)' }}>
                    {item.mitreId}
                  </td>
                  <td
                    className="whitespace-nowrap px-3 py-3 font-semibold tabular-nums"
                    style={{
                      color: item.confidence >= 90 ? 'var(--siem-rose)' : 'var(--siem-sand)',
                    }}
                  >
                    {item.confidence}%
                  </td>
                  <td className="whitespace-nowrap px-3 py-3" style={{ color: 'var(--siem-dim)' }}>
                    {item.source}
                  </td>
                  <td className="whitespace-nowrap py-3 pl-3 pr-4 text-right">
                    {item.type === 'ip' || item.type === 'domain' ? (
                      item.blocked ? (
                        <button
                          type="button"
                          onClick={() => onUnblockIndicator(item.indicator)}
                          aria-label={`Unblock ${item.indicator}`}
                          className="rounded border px-2.5 py-1 text-[11px] font-medium whitespace-nowrap"
                          style={{
                            borderColor: 'var(--siem-mint)',
                            color: 'var(--siem-mint)',
                          }}
                        >
                          Blocked · Unblock
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => onBlockIndicator(item.indicator, item.threatFamily)}
                          aria-label={`Block ${item.indicator}`}
                          className="rounded border px-2.5 py-1 text-[11px] font-medium whitespace-nowrap"
                          style={{
                            borderColor: 'rgba(255, 135, 131, 0.5)',
                            color: 'var(--siem-rose)',
                          }}
                        >
                          Block IOC
                        </button>
                      )
                    ) : (
                      <span className="text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                        Signature Active
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
