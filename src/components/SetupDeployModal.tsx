import { useState } from 'react';
import { Check, Copy, Download, RotateCcw, Send, X } from 'lucide-react';
import type { Protocol, Severity } from '../types/siem.ts';

interface SetupDeployModalProps {
  open: boolean;
  onClose: () => void;
  onIngestSuccess: () => void;
  onResetBaseline: () => Promise<void>;
}

export function SetupDeployModal({
  open,
  onClose,
  onIngestSuccess,
  onResetBaseline,
}: SetupDeployModalProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [ingestRule, setIngestRule] = useState('Suspicious SSH login burst from external scanner');
  const [ingestIp, setIngestIp] = useState('203.0.113.45');
  const [ingestTarget, setIngestTarget] = useState('Proxmox Node 01');
  const [ingestSeverity, setIngestSeverity] = useState<Severity>('high');
  const [ingestProtocol, setIngestProtocol] = useState<Protocol>('SSH');
  const [ingestPort, setIngestPort] = useState('22');
  const [ingestToken, setIngestToken] = useState('');
  const [ingestStatus, setIngestStatus] = useState<string | null>(null);
  const [ingestError, setIngestError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (!open) return null;

  const origin =
    typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Clipboard blocked in headless context
    }
  };

  const dockerSnippet = `git clone <your-homesiem-fork> HomeSIEM && cd HomeSIEM\necho "HOMESIEM_INGEST_TOKEN=$(openssl rand -hex 32)" > .env\ndocker compose up -d --build`;

  const linuxCollectorSnippet = `curl -fsSL ${origin}/api/collectors/homesiem-agent.sh -o homesiem-agent.sh\nchmod +x homesiem-agent.sh\nHOMESIEM_URL="${origin}" ./homesiem-agent.sh`;

  const windowsCollectorSnippet = `Invoke-WebRequest "${origin}/api/collectors/homesiem-windows.ps1" -OutFile homesiem-windows.ps1\n$env:HOMESIEM_URL="${origin}"\n.\\homesiem-windows.ps1`;

  const handleTestIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setIngestError(null);
    setIngestStatus(null);

    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (ingestToken.trim()) {
        headers.Authorization = `Bearer ${ingestToken.trim()}`;
      }
      const resp = await fetch('/api/ingest', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          source: 'setup-tester',
          severity: ingestSeverity,
          category:
            ingestProtocol === 'SSH' ? 'Credential Brute Force' : 'Collector Telemetry',
          rule: ingestRule,
          mitreId: ingestProtocol === 'SSH' ? 'T1110.001' : 'T1071',
          sourceIp: ingestIp,
          targetAlias: ingestTarget,
          protocol: ingestProtocol,
          port: Number(ingestPort) || 22,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setIngestError(data.error || 'Log ingestion failed.');
        return;
      }
      setIngestStatus(
        `Ingested event "${data.event?.rule}" -> status: ${String(data.event?.status).toUpperCase()}.`,
      );
      onIngestSuccess();
    } catch {
      setIngestError('Unable to reach /api/ingest.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Home Network Deployment and Collector Guide"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
      onClick={onClose}
    >
      <div
        className="siem-scroll max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-lg border p-6"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-start justify-between gap-4 border-b pb-4"
          style={{ borderColor: 'var(--siem-border)' }}
        >
          <div>
            <h2 className="text-lg font-semibold" style={{ color: 'var(--siem-text)' }}>
              Deploy & Connect Your Home Network
            </h2>
            <p className="mt-1 text-xs" style={{ color: 'var(--siem-dim)' }}>
              Clone the repo, run via Docker or Node.js, and stream live telemetry from Linux, Raspberry Pi, Proxmox, Windows, and OPNsense.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close deployment guide"
            className="rounded border p-2"
            style={{ borderColor: 'var(--siem-border)', color: 'var(--siem-dim)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-5 space-y-5">
          {/* 1. Self-Host Quickstart */}
          <section className="rounded border p-4" style={{ backgroundColor: 'var(--siem-panel-hi)', borderColor: 'var(--siem-border)' }}>
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
                1. Self-Host with Docker Compose
              </h3>
              <button
                type="button"
                onClick={() => void copyText('docker', dockerSnippet)}
                className="inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[11px]"
                style={{ borderColor: 'var(--siem-border)', color: 'var(--siem-mint)' }}
              >
                {copiedKey === 'docker' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                {copiedKey === 'docker' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre
              className="mt-2.5 overflow-x-auto rounded border p-3 font-mono text-xs"
              style={{
                backgroundColor: 'var(--siem-bg)',
                borderColor: 'var(--siem-border)',
                color: 'var(--siem-steel)',
              }}
            >
              {dockerSnippet}
            </pre>
          </section>

          {/* 2. Host Collectors */}
          <section className="rounded border p-4" style={{ backgroundColor: 'var(--siem-panel-hi)', borderColor: 'var(--siem-border)' }}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
                2. Install Host Log Collectors
              </h3>
              <div className="flex flex-wrap items-center gap-2">
                <a
                  href="/api/collectors/homesiem-agent.sh"
                  download="homesiem-agent.sh"
                  className="inline-flex items-center gap-1 rounded border px-2.5 py-1 font-mono text-[11px]"
                  style={{ borderColor: 'var(--siem-border)', color: 'var(--siem-mint)' }}
                >
                  <Download className="h-3 w-3" />
                  homesiem-agent.sh
                </a>
                <a
                  href="/api/collectors/homesiem-windows.ps1"
                  download="homesiem-windows.ps1"
                  className="inline-flex items-center gap-1 rounded border px-2.5 py-1 font-mono text-[11px]"
                  style={{ borderColor: 'var(--siem-border)', color: 'var(--siem-steel)' }}
                >
                  <Download className="h-3 w-3" />
                  homesiem-windows.ps1
                </a>
              </div>
            </div>

            <div className="mt-3 space-y-3">
              <div>
                <div className="flex items-center justify-between text-xs">
                  <span style={{ color: 'var(--siem-dim)' }}>Linux / Proxmox / Raspberry Pi / macOS</span>
                  <button
                    type="button"
                    onClick={() => void copyText('linux', linuxCollectorSnippet)}
                    className="font-mono text-[11px] hover:underline"
                    style={{ color: 'var(--siem-mint)' }}
                  >
                    {copiedKey === 'linux' ? 'Copied' : 'Copy Command'}
                  </button>
                </div>
                <pre
                  className="mt-1 overflow-x-auto rounded border p-2.5 font-mono text-[11px]"
                  style={{
                    backgroundColor: 'var(--siem-bg)',
                    borderColor: 'var(--siem-border)',
                    color: 'var(--siem-text)',
                  }}
                >
                  {linuxCollectorSnippet}
                </pre>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs">
                  <span style={{ color: 'var(--siem-dim)' }}>Windows 10/11 Security & Defender</span>
                  <button
                    type="button"
                    onClick={() => void copyText('win', windowsCollectorSnippet)}
                    className="font-mono text-[11px] hover:underline"
                    style={{ color: 'var(--siem-steel)' }}
                  >
                    {copiedKey === 'win' ? 'Copied' : 'Copy Command'}
                  </button>
                </div>
                <pre
                  className="mt-1 overflow-x-auto rounded border p-2.5 font-mono text-[11px]"
                  style={{
                    backgroundColor: 'var(--siem-bg)',
                    borderColor: 'var(--siem-border)',
                    color: 'var(--siem-text)',
                  }}
                >
                  {windowsCollectorSnippet}
                </pre>
              </div>
            </div>
          </section>

          {/* 3. Live Ingest Webhook Tester */}
          <section className="rounded border p-4" style={{ backgroundColor: 'var(--siem-panel-hi)', borderColor: 'var(--siem-border)' }}>
            <h3 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
              3. Test Live Log Ingestion (POST /api/ingest)
            </h3>
            <p className="mt-0.5 text-xs" style={{ color: 'var(--siem-dim)' }}>
              Push a real webhook payload into the live SIEM pipeline to test detection and autonomous containment.
            </p>

            <form onSubmit={handleTestIngest} className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <label htmlFor="ingest-rule" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  Event Rule / Summary
                </label>
                <input
                  id="ingest-rule"
                  type="text"
                  value={ingestRule}
                  onChange={(e) => setIngestRule(e.target.value)}
                  className="mt-1 w-full rounded border px-3 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                />
              </div>

              <div>
                <label htmlFor="ingest-ip" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  Source IPv4
                </label>
                <input
                  id="ingest-ip"
                  type="text"
                  value={ingestIp}
                  onChange={(e) => setIngestIp(e.target.value)}
                  className="mt-1 w-full rounded border px-3 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                />
              </div>

              <div>
                <label htmlFor="ingest-target" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  Target Host Alias
                </label>
                <input
                  id="ingest-target"
                  type="text"
                  value={ingestTarget}
                  onChange={(e) => setIngestTarget(e.target.value)}
                  className="mt-1 w-full rounded border px-3 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                />
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label htmlFor="ingest-sev" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                    Severity
                  </label>
                  <select
                    id="ingest-sev"
                    value={ingestSeverity}
                    onChange={(e) => setIngestSeverity(e.target.value as Severity)}
                    className="mt-1 w-full rounded border px-2 py-1.5 font-mono text-xs"
                    style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                  >
                    <option value="critical">critical</option>
                    <option value="high">high</option>
                    <option value="medium">medium</option>
                    <option value="low">low</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="ingest-proto" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                    Protocol
                  </label>
                  <select
                    id="ingest-proto"
                    value={ingestProtocol}
                    onChange={(e) => setIngestProtocol(e.target.value as Protocol)}
                    className="mt-1 w-full rounded border px-2 py-1.5 font-mono text-xs"
                    style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                  >
                    <option value="SSH">SSH</option>
                    <option value="DNS">DNS</option>
                    <option value="SMB">SMB</option>
                    <option value="HTTPS">HTTPS</option>
                    <option value="TCP">TCP</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="ingest-port" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                    Port
                  </label>
                  <input
                    id="ingest-port"
                    type="text"
                    value={ingestPort}
                    onChange={(e) => setIngestPort(e.target.value)}
                    className="mt-1 w-full rounded border px-2 py-1.5 font-mono text-xs"
                    style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                  />
                </div>
              </div>

              <div>
                <label htmlFor="ingest-token" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  Bearer Token (optional if unset)
                </label>
                <input
                  id="ingest-token"
                  type="password"
                  value={ingestToken}
                  onChange={(e) => setIngestToken(e.target.value)}
                  placeholder="HOMESIEM_INGEST_TOKEN"
                  className="mt-1 w-full rounded border px-3 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                />
              </div>

              <div className="sm:col-span-2 flex flex-wrap items-center justify-between gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => void onResetBaseline()}
                  className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-xs"
                  style={{ borderColor: 'var(--siem-border)', color: 'var(--siem-dim)' }}
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Reset Baseline State
                </button>

                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex items-center gap-1.5 rounded px-4 py-2 font-mono text-xs font-semibold disabled:opacity-50"
                  style={{ backgroundColor: 'var(--siem-mint)', color: 'var(--siem-bg)' }}
                >
                  <Send className="h-3.5 w-3.5" />
                  {submitting ? 'Sending...' : 'Send Test Event'}
                </button>
              </div>
            </form>

            {ingestStatus ? (
              <p className="mt-3 font-mono text-xs" style={{ color: 'var(--siem-mint)' }}>
                {ingestStatus}
              </p>
            ) : null}
            {ingestError ? (
              <p className="mt-3 font-mono text-xs" style={{ color: 'var(--siem-rose)' }}>
                {ingestError}
              </p>
            ) : null}
          </section>
        </div>
      </div>
    </div>
  );
}
