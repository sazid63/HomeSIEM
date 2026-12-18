import { useEffect, useRef, useState } from 'react';
import type { DeviceTrust, NetworkDevice, PacketFlow, Protocol, ThemeVariant } from '../types/siem.ts';

interface NetworkTopologyCanvasProps {
  devices: NetworkDevice[];
  flows: PacketFlow[];
  paused: boolean;
  theme: ThemeVariant;
  onTrustChange: (deviceId: string, trust: DeviceTrust) => void;
}

const PROTOCOL_HEX: Record<Protocol, string> = {
  TCP: '#76baff',
  UDP: '#9bbf9b',
  ICMP: '#cf8f6e',
  ARP: '#c6adff',
  IPv6: '#8fc1d8',
  DNS: '#ffca77',
  HTTPS: '#76baff',
  SSH: '#ff8783',
  SMB: '#cf8f6e',
  QUIC: '#c6adff',
};

interface NodePosition {
  device: NetworkDevice;
  x: number;
  y: number;
}

function layoutNodes(devices: NetworkDevice[], width: number, height: number): NodePosition[] {
  const cx = width / 2;
  const cy = height / 2;
  const minDim = Math.min(width, height);

  const core = devices.filter((d) => d.zone === 'CORE');
  const lanDmz = devices.filter((d) => d.zone === 'LAN' || d.zone === 'DMZ');
  const vmNet = devices.filter((d) => d.zone === 'VM' || d.zone === 'NET');

  const positioned: NodePosition[] = [];

  core.forEach((d, i) => {
    const angle = (i / Math.max(1, core.length)) * Math.PI * 2 + 0.45;
    const r = core.length === 1 ? 0 : minDim * 0.145;
    positioned.push({ device: d, x: cx + Math.cos(angle) * r, y: cy + Math.sin(angle) * r });
  });

  lanDmz.forEach((d, i) => {
    const angle = (i / Math.max(1, lanDmz.length)) * Math.PI * 2 - Math.PI / 2;
    const r = minDim * 0.295;
    positioned.push({ device: d, x: cx + Math.cos(angle) * r, y: cy + Math.sin(angle) * r });
  });

  vmNet.forEach((d, i) => {
    const angle = (i / Math.max(1, vmNet.length)) * Math.PI * 2 - Math.PI / 6;
    const r = minDim * 0.425;
    positioned.push({ device: d, x: cx + Math.cos(angle) * r, y: cy + Math.sin(angle) * r });
  });

  return positioned;
}

export function NetworkTopologyCanvas({
  devices,
  flows,
  paused,
  theme,
  onTrustChange,
}: NetworkTopologyCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [selectedId, setSelectedId] = useState<string>(devices[0]?.id ?? '');
  const selectedDevice = devices.find((d) => d.id === selectedId) ?? devices[0];

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let rafId = 0;
    let phase = 0;
    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const renderFrame = () => {
      const rect = canvas.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      const w = Math.max(320, Math.floor(rect.width));
      const h = Math.max(320, Math.floor(rect.height));

      if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
        canvas.width = w * dpr;
        canvas.height = h * dpr;
      }

      ctx.save();
      ctx.scale(dpr, dpr);

      const bgColor = theme === 'dusk' ? '#0c0f18' : '#09101a';
      const ringColor = theme === 'dusk' ? '#27304a' : '#213247';
      const gridColor = theme === 'dusk' ? 'rgba(142, 168, 214, 0.08)' : 'rgba(118, 186, 255, 0.08)';
      const textColor = theme === 'dusk' ? '#dce1ee' : '#e2ebf5';
      const dimColor = theme === 'dusk' ? '#8f97b2' : '#8ea3b8';

      ctx.fillStyle = bgColor;
      ctx.fillRect(0, 0, w, h);

      // Subtle terminal sub-pixel dot matrix inspired by braille.py
      ctx.fillStyle = gridColor;
      for (let gx = 16; gx < w; gx += 18) {
        for (let gy = 16; gy < h; gy += 18) {
          ctx.fillRect(gx, gy, 1.5, 1.5);
        }
      }

      const cx = w / 2;
      const cy = h / 2;
      const minDim = Math.min(w, h);

      // Orbit rings: CORE, LAN/DMZ, VM/NET
      const rings = [
        { r: minDim * 0.145, label: 'CORE' },
        { r: minDim * 0.305, label: 'LAN / DMZ' },
        { r: minDim * 0.425, label: 'VM / WAN' },
      ];
      ctx.font = '10px "JetBrains Mono", monospace';
      rings.forEach((ring) => {
        ctx.beginPath();
        ctx.setLineDash([3, 4]);
        ctx.strokeStyle = ringColor;
        ctx.lineWidth = 1;
        ctx.arc(cx, cy, ring.r, 0, Math.PI * 2);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = dimColor;
        ctx.textAlign = 'left';
        ctx.fillText(ring.label, cx + ring.r * 0.72, cy - ring.r * 0.72);
      });

      const positioned = layoutNodes(devices, w, h);
      const byId = new Map(positioned.map((p) => [p.device.id, p]));

      // Draw edges & animated packet pulses
      flows.forEach((flow, idx) => {
        const from = byId.get(flow.fromId);
        const to = byId.get(flow.toId);
        if (!from || !to) return;

        const protoColor = flow.flagged ? '#ff8783' : PROTOCOL_HEX[flow.protocol] || '#76baff';
        ctx.beginPath();
        ctx.strokeStyle = flow.flagged ? 'rgba(255, 135, 131, 0.55)' : 'rgba(118, 186, 255, 0.24)';
        ctx.lineWidth = flow.flagged ? 1.8 : 1.1;
        ctx.moveTo(from.x, from.y);
        ctx.lineTo(to.x, to.y);
        ctx.stroke();

        // Packet pulse along the edge
        const t = ((phase * 0.012 + idx * 0.23) % 1);
        const px = from.x + (to.x - from.x) * t;
        const py = from.y + (to.y - from.y) * t;
        ctx.beginPath();
        ctx.fillStyle = protoColor;
        ctx.arc(px, py, flow.flagged ? 3.5 : 2.6, 0, Math.PI * 2);
        ctx.fill();
      });

      // Draw device nodes
      positioned.forEach(({ device, x, y }) => {
        const isSelected = device.id === selectedDevice?.id;
        const nodeColor =
          device.trust === 'quarantined'
            ? '#ff8783'
            : device.trust === 'review'
              ? '#ffca77'
              : device.zone === 'CORE'
                ? '#58ebc1'
                : '#76baff';

        if (isSelected) {
          ctx.beginPath();
          ctx.strokeStyle = nodeColor;
          ctx.lineWidth = 1.5;
          ctx.arc(x, y, 13, 0, Math.PI * 2);
          ctx.stroke();
        }

        ctx.beginPath();
        ctx.fillStyle = bgColor;
        ctx.arc(x, y, 8, 0, Math.PI * 2);
        ctx.fill();

        ctx.beginPath();
        ctx.fillStyle = nodeColor;
        ctx.arc(x, y, 5.5, 0, Math.PI * 2);
        ctx.fill();

        ctx.font = '600 11px "JetBrains Mono", monospace';
        ctx.fillStyle = textColor;
        ctx.textAlign = 'center';
        ctx.fillText(device.alias, x, y + 20);

        ctx.font = '10px "JetBrains Mono", monospace';
        ctx.fillStyle = dimColor;
        ctx.fillText(device.ip, x, y + 32);
      });

      ctx.restore();

      if (!paused && !reducedMotion) {
        phase += 1;
        rafId = window.requestAnimationFrame(renderFrame);
      }
    };

    renderFrame();
    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, [devices, flows, paused, theme, selectedDevice?.id]);

  const handleCanvasClick = (evt: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const clickX = evt.clientX - rect.left;
    const clickY = evt.clientY - rect.top;
    const positioned = layoutNodes(devices, rect.width, rect.height);
    let closest: NodePosition | null = null;
    let bestDist = 36;
    for (const item of positioned) {
      const dist = Math.hypot(item.x - clickX, item.y - clickY);
      if (dist < bestDist) {
        bestDist = dist;
        closest = item;
      }
    }
    if (closest) {
      setSelectedId(closest.device.id);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
      <div
        className="lg:col-span-8 flex flex-col rounded-lg border p-4"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b pb-3"
          style={{ borderColor: 'var(--siem-border)' }}
        >
          <div>
            <h2 className="text-sm font-semibold" style={{ color: 'var(--siem-text)' }}>
              Orbital Network Spiderweb
            </h2>
            <p className="text-xs" style={{ color: 'var(--siem-dim)' }}>
              Live packet flow topology across Core, LAN/DMZ, and Tailscale/WAN zones
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]" style={{ color: 'var(--siem-dim)' }}>
            <span>CORE</span>
            <span aria-hidden="true">·</span>
            <span style={{ color: 'var(--siem-steel)' }}>HTTPS/TCP</span>
            <span aria-hidden="true">·</span>
            <span style={{ color: 'var(--siem-sand)' }}>DNS</span>
            <span aria-hidden="true">·</span>
            <span style={{ color: 'var(--siem-rose)' }}>FLAGGED</span>
          </div>
        </div>

        <div className="relative mt-3 h-[380px] w-full overflow-hidden rounded border" style={{ borderColor: 'var(--siem-border)' }}>
          <canvas
            ref={canvasRef}
            data-testid="network-topology-canvas"
            onClick={handleCanvasClick}
            className="h-full w-full cursor-pointer"
          />
        </div>

        <div className="mt-3 flex flex-wrap gap-1.5" role="group" aria-label="Select topology node">
          {devices.map((dev) => {
            const active = dev.id === selectedDevice?.id;
            return (
              <button
                key={dev.id}
                type="button"
                onClick={() => setSelectedId(dev.id)}
                className="rounded border px-2.5 py-1.5 font-mono text-xs transition-colors whitespace-nowrap shrink-0"
                style={{
                  backgroundColor: active ? 'var(--siem-panel-hi)' : 'transparent',
                  borderColor: active ? 'var(--siem-mint)' : 'var(--siem-border)',
                  color: active ? 'var(--siem-mint)' : 'var(--siem-dim)',
                }}
              >
                {dev.alias}
              </button>
            );
          })}
        </div>
      </div>

      <aside
        aria-label="Selected Node Inspector"
        className="lg:col-span-4 flex flex-col justify-between rounded-lg border p-4"
        style={{
          backgroundColor: 'var(--siem-panel)',
          borderColor: 'var(--siem-border)',
        }}
      >
        {selectedDevice ? (
          <div>
            <div className="border-b pb-3" style={{ borderColor: 'var(--siem-border)' }}>
              <div className="flex items-center justify-between gap-2 font-mono text-xs">
                <span style={{ color: 'var(--siem-dim)' }}>{selectedDevice.zone} ZONE</span>
                <span
                  className="font-semibold uppercase"
                  style={{
                    color:
                      selectedDevice.trust === 'quarantined'
                        ? 'var(--siem-rose)'
                        : selectedDevice.trust === 'review'
                          ? 'var(--siem-sand)'
                          : 'var(--siem-mint)',
                  }}
                >
                  {selectedDevice.trust}
                </span>
              </div>
              <h3 className="mt-1 text-base font-semibold" style={{ color: 'var(--siem-text)' }}>
                {selectedDevice.alias}
              </h3>
              <p className="font-mono text-xs" style={{ color: 'var(--siem-dim)' }}>
                {selectedDevice.hostname}
              </p>
            </div>

            <dl className="mt-4 space-y-2.5 font-mono text-xs">
              <div className="flex justify-between gap-2">
                <dt style={{ color: 'var(--siem-dim)' }}>IPv4 Address</dt>
                <dd className="tabular-nums" style={{ color: 'var(--siem-text)' }}>
                  {selectedDevice.ip}
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt style={{ color: 'var(--siem-dim)' }}>MAC Address</dt>
                <dd className="tabular-nums" style={{ color: 'var(--siem-text)' }}>
                  {selectedDevice.mac}
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt style={{ color: 'var(--siem-dim)' }}>Platform</dt>
                <dd className="text-right" style={{ color: 'var(--siem-text)' }}>
                  {selectedDevice.os}
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt style={{ color: 'var(--siem-dim)' }}>Open Ports</dt>
                <dd className="tabular-nums" style={{ color: 'var(--siem-steel)' }}>
                  {selectedDevice.openPorts.join(', ') || 'None'}
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt style={{ color: 'var(--siem-dim)' }}>Throughput</dt>
                <dd className="tabular-nums" style={{ color: 'var(--siem-mint)' }}>
                  {selectedDevice.rxKbps} / {selectedDevice.txKbps} kbps
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt style={{ color: 'var(--siem-dim)' }}>Risk Score</dt>
                <dd
                  className="font-semibold tabular-nums"
                  style={{
                    color:
                      selectedDevice.riskScore >= 60
                        ? 'var(--siem-rose)'
                        : selectedDevice.riskScore >= 30
                          ? 'var(--siem-sand)'
                          : 'var(--siem-mint)',
                  }}
                >
                  {selectedDevice.riskScore} / 100
                </dd>
              </div>
            </dl>

            <div className="mt-5 border-t pt-4" style={{ borderColor: 'var(--siem-border)' }}>
              <h4 className="font-mono text-xs uppercase tracking-wider" style={{ color: 'var(--siem-dim)' }}>
                Active Socket Flows
              </h4>
              <ul className="mt-2 space-y-1.5 font-mono text-xs">
                {flows
                  .filter((f) => f.fromId === selectedDevice.id || f.toId === selectedDevice.id)
                  .slice(0, 4)
                  .map((f) => (
                    <li
                      key={f.id}
                      className="flex items-center justify-between rounded border px-2.5 py-1.5"
                      style={{
                        backgroundColor: 'var(--siem-panel-hi)',
                        borderColor: f.flagged ? 'rgba(255, 135, 131, 0.45)' : 'var(--siem-border)',
                      }}
                    >
                      <span style={{ color: f.flagged ? 'var(--siem-rose)' : 'var(--siem-text)' }}>
                        {f.protocol === f.app ? f.protocol : `${f.protocol} · ${f.app}`}
                      </span>
                      <span className="tabular-nums" style={{ color: 'var(--siem-dim)' }}>
                        {(f.bytesPerSec / 1024).toFixed(0)} kB/s
                      </span>
                    </li>
                  ))}
              </ul>
            </div>
          </div>
        ) : null}

        {selectedDevice ? (
          <div className="mt-5 flex flex-wrap gap-2 border-t pt-4" style={{ borderColor: 'var(--siem-border)' }}>
            {selectedDevice.trust !== 'trusted' ? (
              <button
                type="button"
                onClick={() => onTrustChange(selectedDevice.id, 'trusted')}
                className="flex-1 rounded border px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap"
                style={{
                  borderColor: 'var(--siem-mint)',
                  color: 'var(--siem-mint)',
                  backgroundColor: 'rgba(88, 235, 193, 0.08)',
                }}
              >
                Mark Trusted
              </button>
            ) : null}
            {selectedDevice.trust !== 'quarantined' ? (
              <button
                type="button"
                onClick={() => onTrustChange(selectedDevice.id, 'quarantined')}
                className="flex-1 rounded border px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap"
                style={{
                  borderColor: 'var(--siem-rose)',
                  color: 'var(--siem-rose)',
                  backgroundColor: 'rgba(255, 135, 131, 0.08)',
                }}
              >
                Quarantine Host
              </button>
            ) : null}
          </div>
        ) : null}
      </aside>
    </div>
  );
}
