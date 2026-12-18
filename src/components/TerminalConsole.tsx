import { useRef, useState } from 'react';
import { Terminal } from 'lucide-react';
import { executeTerminalCommand, type TerminalOutputLine } from '../engine/terminalParser.ts';
import type { AttackScenarioId, SiemSnapshot } from '../types/siem.ts';

interface TerminalConsoleProps {
  state: SiemSnapshot;
  onBlock: (indicator: string, kind: 'ip' | 'domain') => Promise<void>;
  onUnblock: (indicator: string) => Promise<void>;
  onQuarantine: (deviceId: string) => Promise<void>;
  onRelease: (deviceId: string) => Promise<void>;
  onSimulate: (scenario: AttackScenarioId) => Promise<void>;
  onTogglePause: () => Promise<void>;
}

const INITIAL_LINES: TerminalOutputLine[] = [
  {
    id: 'init-1',
    tone: 'info',
    text: 'HomeSIEM Interactive SOC Terminal ready. Type "help" for commands.',
  },
];

export function TerminalConsole({
  state,
  onBlock,
  onUnblock,
  onQuarantine,
  onRelease,
  onSimulate,
  onTogglePause,
}: TerminalConsoleProps) {
  const [input, setInput] = useState('');
  const [lines, setLines] = useState<TerminalOutputLine[]>(INITIAL_LINES);
  const [history, setHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState(-1);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const runCommand = async (raw: string) => {
    const cmdText = raw.trim();
    if (!cmdText) return;

    const echoLine: TerminalOutputLine = {
      id: `cmd-${Date.now().toString(36)}`,
      tone: 'dim',
      text: `homesiem@soc:~$ ${cmdText}`,
    };

    const result = executeTerminalCommand(cmdText, state);

    if (result.mutation.kind === 'clear') {
      setLines(INITIAL_LINES);
    } else {
      setLines((prev) => [...prev, echoLine, ...result.lines].slice(-80));
    }

    setHistory((prev) => [cmdText, ...prev].slice(0, 30));
    setHistIdx(-1);
    setInput('');

    switch (result.mutation.kind) {
      case 'block':
        await onBlock(result.mutation.indicator, result.mutation.indicatorKind);
        break;
      case 'unblock':
        await onUnblock(result.mutation.indicator);
        break;
      case 'quarantine':
        await onQuarantine(result.mutation.deviceId);
        break;
      case 'release':
        await onRelease(result.mutation.deviceId);
        break;
      case 'simulate':
        await onSimulate(result.mutation.scenario);
        break;
      case 'toggle_pause':
        await onTogglePause();
        break;
      default:
        break;
    }

    window.setTimeout(() => {
      if (scrollRef.current) {
        scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
      }
    }, 30);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowUp' && history.length > 0) {
      e.preventDefault();
      const nextIdx = Math.min(history.length - 1, histIdx + 1);
      setHistIdx(nextIdx);
      setInput(history[nextIdx]);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (histIdx <= 0) {
        setHistIdx(-1);
        setInput('');
      } else {
        const nextIdx = histIdx - 1;
        setHistIdx(nextIdx);
        setInput(history[nextIdx]);
      }
    }
  };

  const toneColor: Record<TerminalOutputLine['tone'], string> = {
    info: 'var(--siem-steel)',
    ok: 'var(--siem-mint)',
    warn: 'var(--siem-sand)',
    error: 'var(--siem-rose)',
    dim: 'var(--siem-dim)',
  };

  const quickCommands = ['status', 'events open', 'lookup 185.220.101.42', 'devices'];

  return (
    <section
      aria-label="SOC Command Terminal"
      className="rounded-lg border"
      style={{
        backgroundColor: 'var(--siem-panel)',
        borderColor: 'var(--siem-border)',
      }}
    >
      <div
        className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5"
        style={{ borderColor: 'var(--siem-border)' }}
      >
        <div className="flex items-center gap-2 font-mono text-xs font-semibold" style={{ color: 'var(--siem-text)' }}>
          <Terminal className="h-3.5 w-3.5" style={{ color: 'var(--siem-mint)' }} aria-hidden="true" />
          <span>SOC Command Terminal</span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {quickCommands.map((qc) => (
            <button
              key={qc}
              type="button"
              onClick={() => void runCommand(qc)}
              className="rounded border px-2 py-0.5 font-mono text-[11px] transition-colors hover:opacity-90 whitespace-nowrap"
              style={{
                borderColor: 'var(--siem-border)',
                backgroundColor: 'var(--siem-panel-hi)',
                color: 'var(--siem-dim)',
              }}
            >
              {qc}
            </button>
          ))}
        </div>
      </div>

      <div
        ref={scrollRef}
        className="siem-scroll max-h-48 overflow-y-auto px-4 py-3 font-mono text-xs space-y-1"
        style={{ backgroundColor: 'var(--siem-bg)' }}
      >
        {lines.map((ln) => (
          <div key={ln.id} className="whitespace-pre-wrap break-all" style={{ color: toneColor[ln.tone] }}>
            {ln.text}
          </div>
        ))}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void runCommand(input);
        }}
        className="flex items-center gap-2 border-t px-4 py-2.5 font-mono text-xs"
        style={{
          borderColor: 'var(--siem-border)',
          backgroundColor: 'var(--siem-panel-hi)',
        }}
      >
        <label htmlFor="soc-terminal-input" className="shrink-0 font-semibold" style={{ color: 'var(--siem-mint)' }}>
          homesiem@soc:~$
        </label>
        <input
          id="soc-terminal-input"
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Type 'help', 'lookup 185.220.101.42', 'block ...', 'simulate dns'"
          className="w-full bg-transparent text-xs focus:outline-none"
          style={{ color: 'var(--siem-text)' }}
        />
        <button
          type="submit"
          className="rounded border px-3 py-1 text-[11px] font-semibold whitespace-nowrap shrink-0"
          style={{
            borderColor: 'var(--siem-border-hi)',
            color: 'var(--siem-text)',
          }}
        >
          Run
        </button>
      </form>
    </section>
  );
}
