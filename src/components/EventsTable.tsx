import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import type { SecurityEvent, Severity } from '../types/siem.ts';

interface EventsTableProps {
  events: SecurityEvent[];
  compact?: boolean;
  onSelectEvent: (event: SecurityEvent) => void;
  onAcknowledge: (eventId: string) => void;
  onMitigate: (eventId: string) => void;
  onMitigateAll?: () => void;
}

type FilterMode = 'all' | 'open' | 'mitigated' | Severity;

const SEV_COLOR: Record<Severity, string> = {
  critical: 'var(--siem-rose)',
  high: 'var(--siem-clay)',
  medium: 'var(--siem-sand)',
  low: 'var(--siem-steel)',
};

export function EventsTable({
  events,
  compact = false,
  onSelectEvent,
  onAcknowledge,
  onMitigate,
  onMitigateAll,
}: EventsTableProps) {
  const [filter, setFilter] = useState<FilterMode>('all');
  const [query, setQuery] = useState('');
  const openCount = useMemo(
    () => events.filter((e) => e.status === 'open').length,
    [events],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events
      .filter((e) => {
        if (filter === 'open') return e.status === 'open';
        if (filter === 'mitigated') return e.status === 'mitigated';
        if (filter !== 'all') return e.severity === filter;
        return true;
      })
      .filter((e) => {
        if (!q) return true;
        return (
          e.rule.toLowerCase().includes(q) ||
          e.sourceIp.toLowerCase().includes(q) ||
          e.targetAlias.toLowerCase().includes(q) ||
          e.mitreId.toLowerCase().includes(q)
        );
      })
      .slice(0, compact ? 8 : 50);
  }, [events, filter, query, compact]);

  const filterTabs: Array<{ id: FilterMode; label: string }> = [
    { id: 'all', label: 'All' },
    { id: 'open', label: 'Open' },
    { id: 'mitigated', label: 'Mitigated' },
    { id: 'critical', label: 'Critical' },
    { id: 'high', label: 'High' },
  ];

  return (
    <section
      aria-label="Security Events Feed"
      className="rounded-lg border"
      style={{
        backgroundColor: 'var(--siem-panel)',
        borderColor: 'var(--siem-border)',
      }}
    >
      <div
        className="flex flex-col gap-2.5 border-b p-4 xl:flex-row xl:items-center xl:justify-between"
        style={{ borderColor: 'var(--siem-border)' }}
      >
        <div className="min-w-0">
          <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
            Security Events
          </h2>
          <p className="text-xs truncate" style={{ color: 'var(--siem-dim)' }}>
            Newest first · Select any row to inspect or triage
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
              style={{ color: 'var(--siem-dim)' }}
              aria-hidden="true"
            />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter IP, rule..."
              aria-label="Filter security events"
              className="w-36 rounded border py-1.5 pl-8 pr-2.5 font-mono text-xs focus:outline-none sm:w-44"
              style={{
                backgroundColor: 'var(--siem-panel-hi)',
                borderColor: 'var(--siem-border)',
                color: 'var(--siem-text)',
              }}
            />
          </div>

          <div
            className="flex items-center gap-0.5 rounded border p-0.5"
            style={{
              backgroundColor: 'var(--siem-panel-hi)',
              borderColor: 'var(--siem-border)',
            }}
          >
            {filterTabs.map((tab) => {
              const active = filter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFilter(tab.id)}
                  className="rounded px-2 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0"
                  style={{
                    backgroundColor: active ? 'var(--siem-panel)' : 'transparent',
                    color: active ? 'var(--siem-mint)' : 'var(--siem-dim)',
                  }}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {onMitigateAll && openCount > 1 ? (
            <button
              type="button"
              onClick={onMitigateAll}
              className="rounded border px-2.5 py-1 font-mono text-xs font-medium whitespace-nowrap shrink-0"
              style={{
                borderColor: 'rgba(255, 135, 131, 0.45)',
                color: 'var(--siem-rose)',
              }}
            >
              Mitigate All ({openCount})
            </button>
          ) : null}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="p-8 text-center">
          <p className="text-sm font-medium" style={{ color: 'var(--siem-text)' }}>
            No matching security events
          </p>
          <p className="mt-1 text-xs" style={{ color: 'var(--siem-dim)' }}>
            Clear the active filter or run a defense sweep to evaluate live rules.
          </p>
          {filter !== 'all' || query ? (
            <button
              type="button"
              onClick={() => {
                setFilter('all');
                setQuery('');
              }}
              className="mt-3 rounded border px-3 py-1.5 text-xs font-medium"
              style={{
                borderColor: 'var(--siem-border-hi)',
                color: 'var(--siem-text)',
              }}
            >
              Reset Filters
            </button>
          ) : null}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left font-mono text-xs">
            <thead>
              <tr
                className="border-b text-[11px] uppercase tracking-wider"
                style={{
                  borderColor: 'var(--siem-border)',
                  color: 'var(--siem-dim)',
                }}
              >
                <th className="py-2.5 pl-4 pr-2 font-medium">Time</th>
                <th className="px-2 py-2.5 font-medium">Sev</th>
                <th className="px-2.5 py-2.5 font-medium">Rule & Telemetry</th>
                <th className="px-2.5 py-2.5 font-medium">Source / Target</th>
                <th className="px-2 py-2.5 font-medium">Status</th>
                <th className="py-2.5 pl-2 pr-4 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((evt) => {
                const statusColor =
                  evt.status === 'mitigated'
                    ? 'var(--siem-mint)'
                    : evt.status === 'acknowledged'
                      ? 'var(--siem-steel)'
                      : 'var(--siem-sand)';

                return (
                  <tr
                    key={evt.id}
                    className="border-b transition-colors hover:bg-white/[0.02]"
                    style={{ borderColor: 'var(--siem-border)' }}
                  >
                    <td className="whitespace-nowrap py-2.5 pl-4 pr-2 tabular-nums" style={{ color: 'var(--siem-dim)' }}>
                      {evt.clock}
                    </td>
                    <td className="whitespace-nowrap px-2 py-2.5 font-semibold uppercase" style={{ color: SEV_COLOR[evt.severity] }}>
                      {evt.severity}
                    </td>
                    <td className="max-w-[230px] px-2.5 py-2.5">
                      <button
                        type="button"
                        onClick={() => onSelectEvent(evt)}
                        className="block w-full truncate text-left font-sans text-[13px] font-medium hover:underline"
                        style={{ color: 'var(--siem-text)' }}
                      >
                        {evt.rule}
                      </button>
                      <div className="mt-0.5 truncate text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                        {evt.mitreId} · {evt.protocol}/{evt.port}
                        {evt.playbookTriggered ? ` · ${evt.playbookTriggered}` : ''}
                      </div>
                    </td>
                    <td className="max-w-[165px] px-2.5 py-2.5">
                      <div className="truncate tabular-nums" style={{ color: 'var(--siem-text)' }}>
                        {evt.sourceIp}
                      </div>
                      <div className="truncate text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                        {evt.targetAlias}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-2 py-2.5 font-semibold uppercase" style={{ color: statusColor }}>
                      {evt.status}
                    </td>
                    <td className="whitespace-nowrap py-2.5 pl-2 pr-4 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {evt.status === 'open' ? (
                          <>
                            <button
                              type="button"
                              onClick={() => onMitigate(evt.id)}
                              aria-label={`Mitigate ${evt.rule}`}
                              className="rounded border px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap"
                              style={{
                                borderColor: 'rgba(255, 135, 131, 0.45)',
                                color: 'var(--siem-rose)',
                              }}
                            >
                              Block
                            </button>
                            <button
                              type="button"
                              onClick={() => onAcknowledge(evt.id)}
                              aria-label={`Acknowledge ${evt.rule}`}
                              className="rounded border px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap"
                              style={{
                                borderColor: 'var(--siem-border)',
                                color: 'var(--siem-dim)',
                              }}
                            >
                              Ack
                            </button>
                          </>
                        ) : null}
                        <button
                          type="button"
                          onClick={() => onSelectEvent(evt)}
                          aria-label={`Inspect ${evt.rule}`}
                          className="rounded border px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap"
                          style={{
                            borderColor: 'var(--siem-border)',
                            color: 'var(--siem-steel)',
                          }}
                        >
                          Inspect
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
