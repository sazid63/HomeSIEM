import { useState } from 'react';
import type { HostHealth, SiemSnapshot } from '../types/siem.ts';

interface EventVolumeChartProps {
  history: number[];
}

export function EventVolumeChart({ history }: EventVolumeChartProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const peak = Math.max(1, ...history);

  return (
    <div
      className="flex h-full flex-col rounded-lg border p-4"
      style={{
        backgroundColor: 'var(--siem-panel)',
        borderColor: 'var(--siem-border)',
      }}
    >
      <div className="flex items-baseline justify-between gap-4 border-b pb-3" style={{ borderColor: 'var(--siem-border)' }}>
        <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
          Event Volume (24h)
        </h2>
        <span className="font-mono text-xs tabular-nums" style={{ color: 'var(--siem-dim)' }}>
          {hoveredIdx !== null
            ? `-${history.length - hoveredIdx}h: ${history[hoveredIdx]} events`
            : `Peak ${peak} / hr`}
        </span>
      </div>

      <div className="mt-4 flex flex-1 items-end gap-1.5 min-h-[144px]" role="img" aria-label="24-hour security event volume histogram">
        {history.map((val, idx) => {
          const pct = Math.max(6, Math.round((val / peak) * 100));
          const isPeak = val === peak;
          const isHovered = hoveredIdx === idx;
          return (
            <button
              key={idx}
              type="button"
              onMouseEnter={() => setHoveredIdx(idx)}
              onMouseLeave={() => setHoveredIdx(null)}
              onFocus={() => setHoveredIdx(idx)}
              onBlur={() => setHoveredIdx(null)}
              aria-label={`Hour minus ${history.length - idx}: ${val} events`}
              className="group relative flex h-full flex-1 items-end focus:outline-none"
            >
              <span
                className="w-full rounded-t-[2px] transition-opacity duration-150"
                style={{
                  height: `${pct}%`,
                  backgroundColor: isPeak
                    ? 'var(--siem-mint)'
                    : isHovered
                      ? 'var(--siem-sky)'
                      : 'var(--siem-steel)',
                  opacity: isHovered ? 1 : isPeak ? 0.95 : 0.72,
                }}
              />
            </button>
          );
        })}
      </div>

      <div
        className="mt-3 flex items-center justify-between border-t pt-2 font-mono text-[11px] tabular-nums"
        style={{ borderColor: 'var(--siem-border)', color: 'var(--siem-dim)' }}
      >
        <span>-{history.length}h</span>
        <span>-12h</span>
        <span>Now</span>
      </div>
    </div>
  );
}

interface TriageBreakdownProps {
  counts: SiemSnapshot['counts'];
}

export function TriageBreakdown({ counts }: TriageBreakdownProps) {
  const total = Math.max(1, counts.critical + counts.high + counts.medium + counts.low);
  const resolved = counts.mitigated + counts.acknowledged;
  const eventCount = Math.max(1, counts.open + resolved);
  const reviewedPct = Math.round((resolved / eventCount) * 100);

  const rows: Array<{ label: string; value: number; color: string }> = [
    { label: 'CRITICAL', value: counts.critical, color: 'var(--siem-rose)' },
    { label: 'HIGH', value: counts.high, color: 'var(--siem-clay)' },
    { label: 'MEDIUM', value: counts.medium, color: 'var(--siem-sand)' },
    { label: 'LOW', value: counts.low, color: 'var(--siem-steel)' },
    { label: 'MITIGATED', value: counts.mitigated, color: 'var(--siem-mint)' },
  ];

  return (
    <div
      className="flex h-full flex-col rounded-lg border p-4"
      style={{
        backgroundColor: 'var(--siem-panel)',
        borderColor: 'var(--siem-border)',
      }}
    >
      <div className="flex items-baseline justify-between gap-4 border-b pb-3" style={{ borderColor: 'var(--siem-border)' }}>
        <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
          Triage Mix
        </h2>
        <span className="font-mono text-xs tabular-nums" style={{ color: 'var(--siem-dim)' }}>
          {counts.open} open · {counts.mitigated} auto-mitigated
        </span>
      </div>

      <div className="mt-4 flex flex-1 flex-col justify-center space-y-3">
        {rows.map((row) => {
          const widthPct = row.value === 0 ? 0 : Math.max(4, Math.round((row.value / total) * 100));
          return (
            <div key={row.label} className="grid grid-cols-[84px_1fr_36px] items-center gap-3 font-mono text-xs">
              <span className="font-medium" style={{ color: row.color }}>
                {row.label}
              </span>
              <div
                className="h-2 w-full overflow-hidden rounded-[2px]"
                style={{ backgroundColor: 'var(--siem-panel-hi)' }}
              >
                <div
                  className="h-full rounded-[2px] transition-all duration-200"
                  style={{ width: `${Math.min(100, widthPct)}%`, backgroundColor: row.color }}
                />
              </div>
              <span className="text-right tabular-nums" style={{ color: 'var(--siem-text)' }}>
                {row.value}
              </span>
            </div>
          );
        })}
      </div>

      <div
        className="mt-4 flex items-center justify-between border-t pt-2.5 font-mono text-xs tabular-nums"
        style={{ borderColor: 'var(--siem-border)' }}
      >
        <span style={{ color: 'var(--siem-dim)' }}>Containment & Review Rate</span>
        <span className="font-semibold" style={{ color: 'var(--siem-mint)' }}>
          {reviewedPct}%
        </span>
      </div>
    </div>
  );
}

interface HostHealthPanelProps {
  health: HostHealth;
}

function loadColor(pct: number): string {
  if (pct < 60) return 'var(--siem-mint)';
  if (pct < 85) return 'var(--siem-sand)';
  return 'var(--siem-rose)';
}

function heatCellColor(value: number, peak: number, mode: 'rx' | 'tx'): string {
  const ratio = peak > 0 ? value / peak : 0;
  if (mode === 'rx') {
    if (ratio > 0.8) return 'var(--siem-sand)';
    if (ratio > 0.55) return 'var(--siem-mint)';
    if (ratio > 0.3) return 'var(--siem-steel)';
    return 'var(--siem-faint)';
  }
  if (ratio > 0.8) return 'var(--siem-clay)';
  if (ratio > 0.5) return 'var(--siem-lilac)';
  if (ratio > 0.25) return 'var(--siem-sky)';
  return 'var(--siem-faint)';
}

export function HostHealthPanel({ health }: HostHealthPanelProps) {
  const rxPeak = Math.max(1, ...health.rxHistory);
  const txPeak = Math.max(1, ...health.txHistory);

  const meters = [
    { label: 'CPU', value: health.cpu },
    { label: 'MEM', value: health.memory },
    { label: 'DISK', value: health.disk },
  ];

  return (
    <section
      aria-label="Sensor Host Health and Throughput"
      className="rounded-lg border p-4"
      style={{
        backgroundColor: 'var(--siem-panel)',
        borderColor: 'var(--siem-border)',
      }}
    >
      <div className="grid grid-cols-1 gap-4 md:grid-cols-5 md:items-center">
        {meters.map((m) => {
          const color = loadColor(m.value);
          return (
            <div key={m.label} className="font-mono">
              <div className="flex items-center justify-between text-xs">
                <span style={{ color: 'var(--siem-dim)' }}>{m.label}</span>
                <span className="font-semibold tabular-nums" style={{ color }}>
                  {m.value}%
                </span>
              </div>
              <div
                className="mt-1.5 h-2 w-full overflow-hidden rounded-[2px]"
                style={{ backgroundColor: 'var(--siem-panel-hi)' }}
              >
                <div
                  className="h-full transition-all duration-200"
                  style={{ width: `${m.value}%`, backgroundColor: color }}
                />
              </div>
            </div>
          );
        })}

        <div className="font-mono">
          <div className="flex items-center justify-between text-xs">
            <span style={{ color: 'var(--siem-dim)' }}>WAN RX</span>
            <span className="font-semibold tabular-nums" style={{ color: 'var(--siem-mint)' }}>
              {health.rxMbps.toFixed(1)} Mbps
            </span>
          </div>
          <div className="mt-1.5 grid grid-cols-[repeat(16,minmax(0,1fr))] gap-0.5" aria-hidden="true">
            {health.rxHistory.map((v, idx) => (
              <span
                key={idx}
                className="h-2 rounded-[1px]"
                style={{ backgroundColor: heatCellColor(v, rxPeak, 'rx') }}
              />
            ))}
          </div>
        </div>

        <div className="font-mono">
          <div className="flex items-center justify-between text-xs">
            <span style={{ color: 'var(--siem-dim)' }}>WAN TX</span>
            <span className="font-semibold tabular-nums" style={{ color: 'var(--siem-lilac)' }}>
              {health.txMbps.toFixed(1)} Mbps
            </span>
          </div>
          <div className="mt-1.5 grid grid-cols-[repeat(16,minmax(0,1fr))] gap-0.5" aria-hidden="true">
            {health.txHistory.map((v, idx) => (
              <span
                key={idx}
                className="h-2 rounded-[1px]"
                style={{ backgroundColor: heatCellColor(v, txPeak, 'tx') }}
              />
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
