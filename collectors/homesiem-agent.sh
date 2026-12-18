#!/usr/bin/env bash
# HomeSIEM Lightweight Host & Auth Telemetry Collector (Linux / macOS / Raspberry Pi)
# Usage:
#   HOMESIEM_URL="http://192.168.1.20:3000" HOMESIEM_TOKEN="your-token" ./collectors/homesiem-agent.sh

set -euo pipefail

HOMESIEM_URL="${HOMESIEM_URL:-http://localhost:3000}"
HOMESIEM_TOKEN="${HOMESIEM_TOKEN:-}"
HOSTNAME_VAL="$(hostname -s 2>/dev/null || hostname)"
LOCAL_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || ipconfig getifaddr en0 2>/dev/null || echo '127.0.0.1')"

send_event() {
  local payload="$1"
  local auth_header=()
  if [[ -n "$HOMESIEM_TOKEN" ]]; then
    auth_header=(-H "Authorization: Bearer ${HOMESIEM_TOKEN}")
  fi

  curl -fsS -X POST "${HOMESIEM_URL%/}/api/ingest" \
    -H "Content-Type: application/json" \
    "${auth_header[@]}" \
    -d "$payload" >/dev/null
}

# 1. Register / heartbeat this host
send_event "$(cat <<EOF
{
  "source": "homesiem-agent",
  "severity": "low",
  "category": "Sensor Health",
  "rule": "Host collector heartbeat (${HOSTNAME_VAL})",
  "mitreId": "T1562",
  "sourceIp": "${LOCAL_IP}",
  "targetAlias": "${HOSTNAME_VAL}",
  "protocol": "HTTPS",
  "port": 3000,
  "detail": "Linux/Unix host agent verified online and streaming telemetry."
}
EOF
)"

# 2. Scan recent SSH authentication failures if /var/log/auth.log is readable
if [[ -r /var/log/auth.log ]]; then
  while IFS= read -r offender_ip; do
    [[ -z "$offender_ip" ]] && continue
    send_event "$(cat <<EOF
{
  "source": "sshd-auth",
  "severity": "high",
  "category": "Credential Brute Force",
  "rule": "Repeated SSH authentication failures detected on ${HOSTNAME_VAL}",
  "mitreId": "T1110.001",
  "sourceIp": "${offender_ip}",
  "targetAlias": "${HOSTNAME_VAL}",
  "protocol": "SSH",
  "port": 22,
  "detail": "Detected >= 5 failed SSH login attempts in /var/log/auth.log from ${offender_ip}."
}
EOF
)"
  done < <(grep -E "Failed password|Invalid user" /var/log/auth.log | tail -n 100 | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | awk '$1 >= 5 {print $2}')
fi

echo "HomeSIEM collector sync completed for ${HOSTNAME_VAL} (${LOCAL_IP})."
