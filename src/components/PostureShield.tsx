import type { PostureLevel, SensorState } from '../types/siem.ts';

interface PostureShieldProps {
  posture: PostureLevel;
  sensors: SensorState[];
  clock: string;
  paused: boolean;
  hardeningScore?: number;
  onOpenHardening?: () => void;
}

const POSTURE_STYLES: Record<
  PostureLevel,
  { color: string; bg: string; border: string; summary: string }
> = {
  SECURE: {
    color: 'var(--siem-mint)',
    bg: 'rgba(88, 235, 193, 0.08)',
    border: 'rgba(88, 235, 193, 0.35)',
    summary: 'All network perimeters nominal. Automated defenses standing by.',
  },
  WATCH: {
    color: 'var(--siem-sand)',
    bg: 'rgba(255, 202, 119, 0.08)',
    border: 'rgba(255, 202, 119, 0.38)',
    summary: 'Unverified device or medium-severity telemetry requires review.',
  },
  ALERT: {
    color: 'var(--siem-rose)',
    bg: 'rgba(255, 135, 131, 0.1)',
    border: 'rgba(255, 135, 131, 0.45)',
    summary: 'Active critical security incident open. Immediate containment advised.',
  },
};

export function PostureShield({
  posture,
  sensors,
  clock,
  paused,
  hardeningScore,
  onOpenHardening,
}: PostureShieldProps) {
  const style = POSTURE_STYLES[posture];
  const runningCount = sensors.filter((s) => s.status === 'running').length;

  return (
    <section
      aria-label="Network Defense Posture"
      className="rounded-lg border p-4 sm:p-5"
      style={{
        backgroundColor: 'var(--siem-panel)',
        borderColor: 'var(--siem-border)',
      }}
    >
      <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-center gap-4">
          <div
            className="flex h-16 w-14 shrink-0 items-center justify-center rounded-md border"
            style={{
              backgroundColor: style.bg,
              borderColor: style.border,
            }}
            aria-hidden="true"
          >
            {/* Stepped terminal shield crest matching HomeSIEM shield.py silhouette */}
            <svg viewBox="0 0 36 40" className="h-10 w-9">
              <defs>
                <linearGradient id="siem-shield-grad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={style.color} stopOpacity="1" />
                  <stop offset="100%" stopColor={style.color} stopOpacity="0.35" />
                </linearGradient>
              </defs>
              <path
                d="M6 3H30V6H33V22H30V26H26V30H22V34H19V37H17V34H14V30H10V26H6V22H3V6H6V3Z"
                fill="url(#siem-shield-grad)"
              />
              <path
                d="M12 19L16 23L24 14"
                fill="none"
                stroke="var(--siem-bg)"
                strokeWidth="2.5"
                strokeLinecap="square"
                strokeLinejoin="miter"
              />
            </svg>
          </div>

          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-mono">
              <span className="font-semibold tracking-wider" style={{ color: style.color }}>
                POSTURE: {posture}
              </span>
              <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                ·
              </span>
              <span style={{ color: 'var(--siem-dim)' }}>
                {runningCount}/{sensors.length} Sensors Online
              </span>
              <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                ·
              </span>
              <span className="tabular-nums" style={{ color: 'var(--siem-dim)' }}>
                {clock} UTC {paused ? '(Paused)' : '(Streaming)'}
              </span>
              {typeof hardeningScore === 'number' ? (
                <>
                  <span aria-hidden="true" style={{ color: 'var(--siem-faint)' }}>
                    ·
                  </span>
                  <button
                    type="button"
                    onClick={onOpenHardening}
                    className="tabular-nums hover:underline"
                    style={{
                      color:
                        hardeningScore >= 85
                          ? 'var(--siem-mint)'
                          : hardeningScore >= 55
                            ? 'var(--siem-sand)'
                            : 'var(--siem-rose)',
                    }}
                  >
                    Hardening {hardeningScore}%
                  </button>
                </>
              ) : null}
            </div>
            <h1
              className="mt-1 text-lg font-semibold tracking-tight sm:text-xl"
              style={{ color: 'var(--siem-text)' }}
            >
              Home Network Defense Operations
            </h1>
            <p className="mt-0.5 text-sm" style={{ color: 'var(--siem-dim)' }}>
              {style.summary}
            </p>
          </div>
        </div>

        <div
          className="grid grid-cols-2 gap-2 sm:grid-cols-5 lg:shrink-0"
          aria-label="Sensor Pipeline Health"
        >
          {sensors.map((sensor, idx) => {
            const isOk = sensor.status === 'running';
            const statusColor = isOk
              ? 'var(--siem-mint)'
              : sensor.status === 'degraded'
                ? 'var(--siem-sand)'
                : 'var(--siem-rose)';
            return (
              <div
                key={sensor.name}
                className={`rounded border px-3 py-2 font-mono ${
                  idx === sensors.length - 1 ? 'col-span-2 sm:col-span-1' : ''
                }`}
                style={{
                  backgroundColor: 'var(--siem-panel-hi)',
                  borderColor: 'var(--siem-border)',
                }}
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-semibold" style={{ color: 'var(--siem-text)' }}>
                    {sensor.short}
                  </span>
                  <span className="text-[11px]" style={{ color: statusColor }}>
                    {isOk ? 'LIVE' : sensor.status.toUpperCase()}
                  </span>
                </div>
                <div
                  className="mt-1 truncate text-[11px] tabular-nums"
                  style={{ color: 'var(--siem-dim)' }}
                  title={`${sensor.name}: ${sensor.eventsPerSec} evt/s, ${sensor.latencyMs}ms`}
                >
                  {sensor.name} · {sensor.eventsPerSec}/s
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
