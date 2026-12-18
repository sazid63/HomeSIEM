<#
.SYNOPSIS
  HomeSIEM Windows Security & Defender Log Forwarder
.EXAMPLE
  $env:HOMESIEM_URL="http://192.168.1.20:3000"
  $env:HOMESIEM_TOKEN="your-token"
  .\collectors\homesiem-windows.ps1
#>

$ServerUrl = if ($env:HOMESIEM_URL) { $env:HOMESIEM_URL.TrimEnd('/') } else { "http://localhost:3000" }
$Token = $env:HOMESIEM_TOKEN
$HostName = $env:COMPUTERNAME
$LocalIp = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike "127.*" -and $_.PrefixOrigin -ne "WellKnown" } | Select-Object -First 1 -ExpandProperty IPAddress)
if (-not $LocalIp) { $LocalIp = "127.0.0.1" }

$Headers = @{ "Content-Type" = "application/json" }
if ($Token) { $Headers["Authorization"] = "Bearer $Token" }

# Forward recent failed logon attempts (Event ID 4625)
try {
  $FailedLogons = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddMinutes(-15) } -ErrorAction SilentlyContinue | Select-Object -First 10
  foreach ($evt in $FailedLogons) {
    $Payload = @{
      source = "windows-security"
      severity = "high"
      category = "Credential Brute Force"
      rule = "Windows failed logon (Event 4625) on $HostName"
      mitreId = "T1110"
      sourceIp = $LocalIp
      targetAlias = $HostName
      protocol = "SMB"
      port = 445
      detail = ($evt.Message -split "`n")[0]
    } | ConvertTo-Json -Compress

    Invoke-RestMethod -Uri "$ServerUrl/api/ingest" -Method Post -Headers $Headers -Body $Payload | Out-Null
  }
} catch {
  Write-Warning "Run PowerShell as Administrator to read the Windows Security Event Log."
}

Write-Host "HomeSIEM Windows collector run complete for $HostName ($LocalIp)."
