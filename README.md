<div align="center">

# 🛡️ HomeSIEM · Autonomous Home Network Defense Shield

[![SIEM Status](https://img.shields.io/badge/PERIMETER-SECURE-58ebc1?style=for-the-badge&logo=shield&logoColor=58ebc1)](https://github.com/sazid63/HomeSIEM)
[![Sensors](https://img.shields.io/badge/SENSORS-5%2F5%20ONLINE-38bdf8?style=for-the-badge&logo=target&logoColor=38bdf8)](https://github.com/sazid63/HomeSIEM)
[![Hardening Score](https://img.shields.io/badge/HARDENING-100%25-a78bfa?style=for-the-badge&logo=letsencrypt&logoColor=a78bfa)](https://github.com/sazid63/HomeSIEM)
[![License](https://img.shields.io/badge/LICENSE-Apache%202.0-blue?style=for-the-badge)](https://github.com/sazid63/HomeSIEM)

<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=9,11,18,88,235,193&height=140&section=header&text=ULTIMATE%20HOME%20NETWORK%20SHIELD&fontSize=24&fontColor=58ebc1&fontFamily=JetBrains+Mono&animation=fadeIn&desc=Autonomous%20SOAR%20·%20OPNsense%20·%20Pi-hole%20·%20Proxmox%20·%20Tailscale%20·%20Suricata&descSize=13&descColor=94a3b8" />
</p>

</div>

---

> *"The ultimate open-source home network defense system. Transform your router, Proxmox hypervisor, Raspberry Pi, and personal computers into an impenetrable, self-defending fortress."*

---

## ⚡ Live Shield Telemetry & Threat Matrix

```ascii
 ╔═══════════════════════════════════════════════════════════════════════════════╗
 ║  [████████████████████] POSTURE: SECURE (100% Hardened)                       ║
 ║  Sysmon64: LIVE (17/s) · WinDefend: LIVE · Tailscale: LIVE · Suricata: ACTIVE ║
 ╚═══════════════════════════════════════════════════════════════════════════════╝
```

---

## 🛡️ Core Defensive Pillars

| Shield Module | Capabilities & Active Defenses |
| :--- | :--- |
| **🛡️ Posture-Reactive Shield** | Real-time `SECURE` / `WATCH` / `ALERT` threat calculation driven by unverified devices, active intrusion attempts, and sensor heartbeat. |
| **🕸️ Orbital Network Spiderweb** | Zone-aware topology (`CORE`, `LAN`, `DMZ`, `VM`, `NET`) with live protocol packet pulses, risk scoring, and one-click host isolation. |
| **📡 Active LAN Port Scanner** | Secure localhost & private RFC1918 port probes (`21/FTP`, `23/Telnet`, `445/SMB`, `3389/RDP`, `8006/Proxmox`) with instant vulnerability grading. |
| **⚡ Autonomous SOAR Playbooks** | Zero-latency automated containment: SSH brute-force auto-block, DNS C2 sinkholing, lateral port-scan VLAN isolation, and ransomware arrest. |
| **🌐 Multi-Platform Firewall Exporter** | Instantly export live blocklists and sinkholes to **OPNsense (`pfctl`)**, **Linux (`nftables`)**, **Pi-hole (`dnsmasq`)**, and **Windows Firewall**. |
| **🤖 Gemini AI SOC Analyst** | Deep-dive incident root-cause triage, exposure assessment, MITRE ATT&CK mapping, and actionable hardening recommendations. |

---

## 🚀 60-Second Deployment

### Option A: Local Node.js / Bun Dev Console
```bash
git clone https://github.com/sazid63/HomeSIEM.git
cd HomeSIEM
cp .env.example .env
npm install
npm run dev
```
*(Open `http://localhost:3000`)*

### Option B: Self-Hosted Docker Fortress
```bash
git clone https://github.com/sazid63/HomeSIEM.git
cd HomeSIEM
# Optional: generate an authenticated token for your LAN log collectors
echo "HOMESIEM_INGEST_TOKEN=$(openssl rand -hex 32)" > .env
docker compose up -d --build
```

---

## 📡 Connecting Your Home Devices & Routers

1. **Stream Linux / Proxmox / Raspberry Pi Logs**:
   ```bash
   chmod +x collectors/homesiem-agent.sh
   HOMESIEM_URL="http://<homesiem-host>:3000" HOMESIEM_TOKEN="<token>" ./collectors/homesiem-agent.sh
   ```
2. **Stream Windows 10/11 Security & Defender Events**:
   ```powershell
   $env:HOMESIEM_URL="http://<homesiem-host>:3000"
   $env:HOMESIEM_TOKEN="<token>"
   .\collectors\homesiem-windows.ps1
   ```
3. **Enforce Firewall Rules**:
   Navigate to **Playbooks -> Firewall & DNS Blocklist Exporter** in the console to copy or download ready-to-run router packets filters.

---

## 🧪 Testing & Verification

```bash
# Run unit tests (hardening audit, port risk assessment, SOAR playbooks)
npx --yes tsx --test src/engine/siemEngine.test.ts

# Type-check and build production bundle
npm run lint
npm run build
```

---

<div align="center">
<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=88,235,193,9,11,18&height=80&section=footer&text=STAY%20SECURE%20·%20DEFEND%20YOUR%20HOME%20LAB&fontSize=14&fontColor=58ebc1&fontFamily=JetBrains+Mono" />
</p>
</div>

## Related defensive lab

[Honeypot](https://github.com/sazid63/Honeypot) is a separate Rust sensor for observing connections to decoy services. Its [threat model](https://github.com/sazid63/Honeypot/blob/105608891007d8200af3b072e517f64e70317f8b/docs/THREAT-MODEL.md) spells out what it does and does not protect.
