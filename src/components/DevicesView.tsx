import { useState } from 'react';
import { Plus, Radar, X } from 'lucide-react';
import { HardeningAuditPanel } from './HardeningAuditPanel.tsx';
import type {
  AddDeviceInput,
  DeviceTrust,
  DeviceZone,
  HostScanResult,
  SiemSnapshot,
} from '../types/siem.ts';

interface DevicesViewProps {
  state: SiemSnapshot;
  onTrustChange: (deviceId: string, trust: DeviceTrust) => void;
  onApplyFix: (findingId: string) => void;
  onAddDevice: (input: AddDeviceInput) => Promise<{ ok: boolean; error?: string }>;
  onScanIp: (ip: string) => Promise<{ scan?: HostScanResult; error?: string }>;
}

export function DevicesView({
  state,
  onTrustChange,
  onApplyFix,
  onAddDevice,
  onScanIp,
}: DevicesViewProps) {
  const { devices } = state;
  const [zoneFilter, setZoneFilter] = useState<'ALL' | DeviceZone>('ALL');
  const [showAddForm, setShowAddForm] = useState(false);
  const [scanIp, setScanIp] = useState('127.0.0.1');
  const [scanningIp, setScanningIp] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<HostScanResult | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [alias, setAlias] = useState('');
  const [hostname, setHostname] = useState('');
  const [ip, setIp] = useState('');
  const [mac, setMac] = useState('');
  const [zone, setZone] = useState<DeviceZone>('LAN');
  const [os, setOs] = useState('Debian 12');
  const [vendor, setVendor] = useState('Self-Hosted');
  const [portsRaw, setPortsRaw] = useState('22, 443');
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const filtered = devices.filter((d) => zoneFilter === 'ALL' || d.zone === zoneFilter);

  const handleSubmitDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSubmitting(true);

    const openPorts = portsRaw
      .split(/[,\s]+/)
      .map((s) => Number(s.trim()))
      .filter((p) => Number.isInteger(p) && p > 0 && p <= 65535);

    const res = await onAddDevice({
      alias: alias.trim(),
      hostname: hostname.trim() || alias.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-'),
      ip: ip.trim(),
      mac: mac.trim() || '02:42:ac:11:00:10',
      zone,
      os: os.trim() || 'Linux',
      vendor: vendor.trim() || 'Generic',
      openPorts,
    });

    setSubmitting(false);
    if (!res.ok) {
      setFormError(res.error || 'Could not register device.');
      return;
    }

    setAlias('');
    setHostname('');
    setIp('');
    setMac('');
    setShowAddForm(false);
  };

  const runPortScan = async (ipToScan: string) => {
    const clean = ipToScan.trim();
    if (!clean) {
      setScanError('Enter a private LAN IPv4 address or 127.0.0.1.');
      return;
    }
    setScanIp(clean);
    setScanningIp(clean);
    setScanError(null);
    const res = await onScanIp(clean);
    setScanningIp(null);
    if (res.error) {
      setScanError(res.error);
      return;
    }
    if (res.scan) {
      setScanResult(res.scan);
    }
  };

  return (
    <div className="space-y-4">
      <HardeningAuditPanel state={state} onApplyFix={onApplyFix} />

      <section
        aria-label="Active LAN Port Scanner"
        className="rounded-lg border p-4 sm:p-5"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
      >
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
              Active LAN Port & Exposure Scanner
            </h2>
            <p className="mt-0.5 text-xs" style={{ color: 'var(--siem-dim)' }}>
              Probe private RFC1918 LAN hosts or localhost for exposed Telnet, FTP, SMB, RDP, VNC, or web consoles
            </p>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runPortScan(scanIp);
            }}
            className="flex items-center gap-2"
          >
            <input
              type="text"
              value={scanIp}
              onChange={(e) => setScanIp(e.target.value)}
              aria-label="LAN IPv4 address to scan"
              placeholder="192.168.1.1 or 127.0.0.1"
              className="w-48 rounded border px-3 py-1.5 font-mono text-xs focus:outline-none sm:w-56"
              style={{
                backgroundColor: 'var(--siem-panel-hi)',
                borderColor: 'var(--siem-border)',
                color: 'var(--siem-text)',
              }}
            />
            <button
              type="submit"
              disabled={scanningIp !== null}
              className="inline-flex items-center gap-1.5 rounded px-3.5 py-1.5 font-mono text-xs font-semibold disabled:opacity-50 whitespace-nowrap"
              style={{
                backgroundColor: 'var(--siem-mint)',
                color: 'var(--siem-bg)',
              }}
            >
              <Radar className="h-3.5 w-3.5" />
              {scanningIp ? `Scanning ${scanningIp}...` : 'Scan Ports'}
            </button>
          </form>
        </div>

        {scanError ? (
          <p role="alert" className="mt-3 font-mono text-xs" style={{ color: 'var(--siem-rose)' }}>
            {scanError}
          </p>
        ) : null}

        {scanResult ? (
          <div
            className="mt-3 rounded border p-3.5"
            style={{
              backgroundColor: 'var(--siem-panel-hi)',
              borderColor: 'var(--siem-border)',
            }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
              <span style={{ color: 'var(--siem-text)' }}>
                Target: <strong>{scanResult.targetIp}</strong>
              </span>
              <span
                className="tabular-nums"
                style={{
                  color:
                    scanResult.riskScore >= 50
                      ? 'var(--siem-rose)'
                      : scanResult.riskScore >= 25
                        ? 'var(--siem-sand)'
                        : 'var(--siem-mint)',
                }}
              >
                Exposure Risk: {scanResult.riskScore}/100 · {scanResult.openPorts.length} open ports
              </span>
            </div>
            <p className="mt-1 text-xs" style={{ color: 'var(--siem-dim)' }}>
              {scanResult.summary}
            </p>
            {scanResult.openPorts.length > 0 ? (
              <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {scanResult.openPorts.map((p) => (
                  <div
                    key={p.port}
                    className="rounded border px-3 py-2 font-mono text-[11px]"
                    style={{
                      backgroundColor: 'var(--siem-bg)',
                      borderColor: 'var(--siem-border)',
                    }}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold" style={{ color: 'var(--siem-text)' }}>
                        TCP/{p.port} · {p.service}
                      </span>
                      <span
                        className="uppercase"
                        style={{
                          color:
                            p.risk === 'critical' || p.risk === 'high'
                              ? 'var(--siem-rose)'
                              : p.risk === 'medium'
                                ? 'var(--siem-sand)'
                                : 'var(--siem-mint)',
                        }}
                      >
                        {p.risk}
                      </span>
                    </div>
                    <p className="mt-0.5 font-sans text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                      {p.note}
                    </p>
                  </div>
                ))}
              </div>
            ) : null}
          </div>
        ) : null}
      </section>

      <section
        aria-label="Monitored Network Devices"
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
            <h2 className="text-base font-semibold" style={{ color: 'var(--siem-text)' }}>
              Home Network Asset Inventory
            </h2>
            <p className="text-xs" style={{ color: 'var(--siem-dim)' }}>
              {devices.filter((d) => d.trust === 'review').length} unrecognized ·{' '}
              {devices.filter((d) => d.trust === 'quarantined').length} quarantined ·{' '}
              {devices.length} total endpoints
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              className="flex items-center gap-1 rounded border p-0.5"
              style={{
                backgroundColor: 'var(--siem-panel-hi)',
                borderColor: 'var(--siem-border)',
              }}
            >
              {(['ALL', 'CORE', 'LAN', 'DMZ', 'VM', 'NET'] as const).map((z) => (
                <button
                  key={z}
                  type="button"
                  onClick={() => setZoneFilter(z)}
                  className="rounded px-2.5 py-1 font-mono text-xs font-medium transition-colors whitespace-nowrap"
                  style={{
                    backgroundColor: zoneFilter === z ? 'var(--siem-panel)' : 'transparent',
                    color: zoneFilter === z ? 'var(--siem-mint)' : 'var(--siem-dim)',
                  }}
                >
                  {z}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => {
                setFormError(null);
                setShowAddForm((v) => !v);
              }}
              className="inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-xs font-semibold whitespace-nowrap"
              style={{
                borderColor: showAddForm ? 'var(--siem-border-hi)' : 'var(--siem-mint)',
                backgroundColor: showAddForm ? 'var(--siem-panel-hi)' : 'rgba(88, 235, 193, 0.1)',
                color: showAddForm ? 'var(--siem-text)' : 'var(--siem-mint)',
              }}
            >
              {showAddForm ? <X className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
              {showAddForm ? 'Cancel' : 'Add Device'}
            </button>
          </div>
        </div>

        {showAddForm ? (
          <form
            onSubmit={(e) => void handleSubmitDevice(e)}
            className="border-b p-4"
            style={{
              backgroundColor: 'var(--siem-panel-hi)',
              borderColor: 'var(--siem-border)',
            }}
          >
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
                Register Home Endpoint or Server
              </h3>
              <span className="font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                Automatically evaluated by Hardening Audit
              </span>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <label htmlFor="dev-alias" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  Device Alias *
                </label>
                <input
                  id="dev-alias"
                  type="text"
                  required
                  value={alias}
                  onChange={(e) => setAlias(e.target.value)}
                  placeholder="e.g. Raspberry Pi Hole 2"
                  className="mt-1 w-full rounded border px-2.5 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                />
              </div>

              <div>
                <label htmlFor="dev-ip" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  IPv4 Address *
                </label>
                <input
                  id="dev-ip"
                  type="text"
                  required
                  value={ip}
                  onChange={(e) => setIp(e.target.value)}
                  placeholder="192.168.1.99"
                  className="mt-1 w-full rounded border px-2.5 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                />
              </div>

              <div>
                <label htmlFor="dev-zone" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  Network Zone
                </label>
                <select
                  id="dev-zone"
                  value={zone}
                  onChange={(e) => setZone(e.target.value as DeviceZone)}
                  className="mt-1 w-full rounded border px-2.5 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                >
                  <option value="CORE">CORE</option>
                  <option value="LAN">LAN</option>
                  <option value="DMZ">DMZ</option>
                  <option value="VM">VM</option>
                  <option value="NET">NET</option>
                </select>
              </div>

              <div>
                <label htmlFor="dev-ports" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  Open Ports (comma separated)
                </label>
                <input
                  id="dev-ports"
                  type="text"
                  value={portsRaw}
                  onChange={(e) => setPortsRaw(e.target.value)}
                  placeholder="22, 443"
                  className="mt-1 w-full rounded border px-2.5 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                />
              </div>

              <div>
                <label htmlFor="dev-hostname" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  Hostname
                </label>
                <input
                  id="dev-hostname"
                  type="text"
                  value={hostname}
                  onChange={(e) => setHostname(e.target.value)}
                  placeholder="pi-dns.home.arpa"
                  className="mt-1 w-full rounded border px-2.5 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                />
              </div>

              <div>
                <label htmlFor="dev-mac" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  MAC Address
                </label>
                <input
                  id="dev-mac"
                  type="text"
                  value={mac}
                  onChange={(e) => setMac(e.target.value)}
                  placeholder="02:42:ac:11:00:10"
                  className="mt-1 w-full rounded border px-2.5 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                />
              </div>

              <div>
                <label htmlFor="dev-os" className="block font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                  Operating System
                </label>
                <input
                  id="dev-os"
                  type="text"
                  value={os}
                  onChange={(e) => setOs(e.target.value)}
                  className="mt-1 w-full rounded border px-2.5 py-1.5 font-mono text-xs"
                  style={{ backgroundColor: 'var(--siem-bg)', borderColor: 'var(--siem-border)', color: 'var(--siem-text)' }}
                />
              </div>

              <div className="flex items-end">
                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full rounded px-4 py-1.5 font-mono text-xs font-semibold disabled:opacity-50"
                  style={{
                    backgroundColor: 'var(--siem-mint)',
                    color: 'var(--siem-bg)',
                  }}
                >
                  {submitting ? 'Adding...' : 'Register Device'}
                </button>
              </div>
            </div>

            {formError ? (
              <p role="alert" className="mt-2.5 font-mono text-xs" style={{ color: 'var(--siem-rose)' }}>
                {formError}
              </p>
            ) : null}
          </form>
        ) : null}

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left font-mono text-xs">
            <thead>
              <tr
                className="border-b text-[11px] uppercase tracking-wider"
                style={{ borderColor: 'var(--siem-border)', color: 'var(--siem-dim)' }}
              >
                <th className="py-2.5 pl-4 pr-3 font-medium">Asset</th>
                <th className="px-3 py-2.5 font-medium">Zone</th>
                <th className="px-3 py-2.5 font-medium">IP / MAC</th>
                <th className="px-3 py-2.5 font-medium">Exposed Ports</th>
                <th className="px-3 py-2.5 font-medium">Trust Policy</th>
                <th className="px-3 py-2.5 text-right font-medium">Alerts</th>
                <th className="px-3 py-2.5 text-right font-medium">Risk</th>
                <th className="py-2.5 pl-3 pr-4 text-right font-medium">Controls</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((dev) => {
                const trustColor =
                  dev.trust === 'quarantined'
                    ? 'var(--siem-rose)'
                    : dev.trust === 'review'
                      ? 'var(--siem-sand)'
                      : 'var(--siem-mint)';

                return (
                  <tr
                    key={dev.id}
                    className="border-b transition-colors hover:bg-white/[0.02]"
                    style={{ borderColor: 'var(--siem-border)' }}
                  >
                    <td className="py-3 pl-4 pr-3 font-sans">
                      <div className="text-[13px] font-semibold" style={{ color: 'var(--siem-text)' }}>
                        {dev.alias}
                      </div>
                      <div className="font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                        {dev.hostname} · {dev.os}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3" style={{ color: 'var(--siem-steel)' }}>
                      {dev.zone}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 tabular-nums">
                      <div style={{ color: 'var(--siem-text)' }}>{dev.ip}</div>
                      <div className="text-[11px]" style={{ color: 'var(--siem-dim)' }}>
                        {dev.mac}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 tabular-nums" style={{ color: 'var(--siem-dim)' }}>
                      {dev.openPorts.join(', ') || '—'}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 font-semibold uppercase" style={{ color: trustColor }}>
                      {dev.trust}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-right tabular-nums" style={{ color: 'var(--siem-text)' }}>
                      {dev.alertCount}
                    </td>
                    <td
                      className="whitespace-nowrap px-3 py-3 text-right font-semibold tabular-nums"
                      style={{
                        color:
                          dev.riskScore >= 60
                            ? 'var(--siem-rose)'
                            : dev.riskScore >= 30
                              ? 'var(--siem-sand)'
                              : 'var(--siem-mint)',
                      }}
                    >
                      {dev.riskScore}
                    </td>
                    <td className="whitespace-nowrap py-3 pl-3 pr-4 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={scanningIp !== null}
                          onClick={() => void runPortScan(dev.ip)}
                          aria-label={`Scan ports on ${dev.alias}`}
                          className="rounded border px-2.5 py-1 text-[11px] font-medium whitespace-nowrap disabled:opacity-50"
                          style={{
                            borderColor: 'var(--siem-border)',
                            color: 'var(--siem-steel)',
                          }}
                        >
                          Scan
                        </button>
                        {dev.trust !== 'trusted' ? (
                          <button
                            type="button"
                            onClick={() => onTrustChange(dev.id, 'trusted')}
                            aria-label={`Trust ${dev.alias}`}
                            className="rounded border px-2.5 py-1 text-[11px] font-medium whitespace-nowrap"
                            style={{
                              borderColor: 'var(--siem-mint)',
                              color: 'var(--siem-mint)',
                            }}
                          >
                            Trust
                          </button>
                        ) : null}
                        {dev.trust !== 'quarantined' ? (
                          <button
                            type="button"
                            onClick={() => onTrustChange(dev.id, 'quarantined')}
                            aria-label={`Quarantine ${dev.alias}`}
                            className="rounded border px-2.5 py-1 text-[11px] font-medium whitespace-nowrap"
                            style={{
                              borderColor: 'rgba(255, 135, 131, 0.5)',
                              color: 'var(--siem-rose)',
                            }}
                          >
                            Quarantine
                          </button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

