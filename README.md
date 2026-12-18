# HomeSIEM Defense Console

An autonomous home-network Security Information & Event Management (SIEM) and SOC terminal dashboard, forked and upgraded from `sazid63/HomeSIEM`. Built for home-lab operators running OPNsense/pfSense, Pi-hole/AdGuard, Proxmox, Tailscale, Suricata, and Windows/Linux endpoints.

## Key Capabilities

- **Posture-Reactive SOC Console**: Real-time `SECURE` / `WATCH` / `ALERT` posture shield, sensor pipeline health (`Sysmon64`, `WinDefend`, `Tailscale`, `npcap`, `Suricata`), 24h event histogram, and bandwidth heat strips.
- **Orbital Network Spiderweb**: Interactive zone-aware network topology (`CORE`, `LAN/DMZ`, `VM/WAN`) with live protocol packet pulses and one-click host quarantine.
- **Real-Time Threat Intelligence & MITRE ATT&CK Matrix**: Live IOC lookup (`IPv4`, `domain`, `SHA-256`, `CVE`) with public DNS & Shodan InternetDB enrichment, curated ThreatFox/AbuseIPDB/Spamhaus feeds, and tactic coverage visibility.
- **Automated Incident Response (SOAR)**: Toggleable autonomous playbooks (SSH brute-force auto-block, DNS C2 sinkhole, lateral scanner VLAN isolation, SMB ransomware containment), immutable audit log with one-click rollback, and **multi-platform firewall rule export** (`OPNsense pfctl`, `Linux nftables`, `Pi-hole`, `Windows Firewall`).
- **Home Network Hardening Audit**: Deterministic posture scoring that flags unrecognized LAN/DMZ devices, risky exposed ports (`23/Telnet`, `445/SMB`, `3389/RDP`), and disabled autonomous defenses with one-click remediation.
- **Live Log Ingestion & Self-Hosted Persistence**: `POST /api/ingest` webhook for Linux, macOS, Raspberry Pi, Windows, and router syslog forwarders, persisted locally to `.data/homesiem-state.json`.

## Quickstart (Clone & Run in 60 Seconds)

```bash
git clone https://github.com/sazid63/HomeSIEM.git HomeSIEM
cd HomeSIEM
cp .env.example .env
npm install
npm run dev
```

Open `http://localhost:3000`.

### Self-Hosted Docker Deployment

```bash
# Optional: generate a shared secret for remote log collectors
echo "HOMESIEM_INGEST_TOKEN=$(openssl rand -hex 32)" > .env
# Optional: add GEMINI_API_KEY=<your-key> to .env for AI incident triage
docker compose up -d --build
```

## Connecting Your Home Network & Devices

1. **Optional Environment Variables (`.env`)**:
   - `HOMESIEM_INGEST_TOKEN`: Any random secret you generate (e.g. `openssl rand -hex 32`) to protect `POST /api/ingest` on your LAN. Leave unset for local testing.
   - `HOMESIEM_STATE_FILE`: Local JSON persistence path (defaults automatically to `.data/homesiem-state.json`).
   - `GEMINI_API_KEY`: Optional Gemini API key for AI incident triage in the Event Drawer.
2. **Stream Linux / Proxmox / Raspberry Pi Telemetry**:
   ```bash
   chmod +x collectors/homesiem-agent.sh
   HOMESIEM_URL="http://<homesiem-host>:3000" HOMESIEM_TOKEN="<token>" ./collectors/homesiem-agent.sh
   ```
3. **Stream Windows Security / Defender Events**:
   ```powershell
   $env:HOMESIEM_URL="http://<homesiem-host>:3000"
   $env:HOMESIEM_TOKEN="<token>"
   .\collectors\homesiem-windows.ps1
   ```
4. **Enforce Blocked IPs & Domains on Your Router / DNS**:
   Open **Playbooks -> Firewall Rule Export** in the HomeSIEM UI to copy or download live rulesets for **OPNsense (`pfctl`)**, **Linux (`nftables`)**, **Pi-hole**, or **Windows Defender Firewall**.

## Running Tests & Verification

```bash
npx --yes tsx --test src/engine/siemEngine.test.ts
npm run lint
npm run build
```
