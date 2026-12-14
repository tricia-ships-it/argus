<#
  argus_forward.ps1, a small Windows log forwarder for the Argus SIEM.

  It reads recent Windows event logs and posts them to your Argus server's
  ingest endpoint. It only reads and sends. It never changes anything on the
  host. Run it on a Windows machine whose logs you want Argus to watch.

  Example:
    powershell -ExecutionPolicy Bypass -File argus_forward.ps1 `
        -Server "http://argus.internal:8080" -Key "PASTE-YOUR-INGEST-KEY"

  Get the server address and the key from Argus under Settings, SIEM and log
  collection. Leave it running in a window, or set it up as a Scheduled Task to
  run at startup.
#>
param(
  [Parameter(Mandatory = $true)][string]$Server,
  [Parameter(Mandatory = $true)][string]$Key,
  [int]$IntervalSeconds = 60,
  [string[]]$Logs = @("Security", "System"),
  [int]$MaxPerPoll = 200
)

$ErrorActionPreference = "Stop"
$ingest = ($Server.TrimEnd("/")) + "/api/ingest"
$headers = @{ "X-Argus-Key" = $Key }
$since = (Get-Date).AddMinutes(-5)
$host_name = $env:COMPUTERNAME

function Convert-Level($lvl) {
  switch ($lvl) {
    "Critical" { "Critical" }
    "Error"    { "High" }
    "Warning"  { "Medium" }
    "Information" { "Info" }
    default    { "Info" }
  }
}

Write-Host "Argus forwarder started. Sending $($Logs -join ', ') from $host_name to $ingest"
Write-Host "Press Ctrl+C to stop."

while ($true) {
  $batch = @()
  foreach ($log in $Logs) {
    try {
      $evs = Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since } -MaxEvents $MaxPerPoll -ErrorAction SilentlyContinue
    } catch { $evs = @() }
    foreach ($e in $evs) {
      $batch += [pscustomobject]@{
        host        = $host_name
        ts          = $e.TimeCreated.ToString("s")
        severity    = (Convert-Level $e.LevelDisplayName)
        source      = $e.ProviderName
        event_type  = $log.ToLower()
        message     = ($e.Message -replace "\s+", " ").Trim()
        raw         = "EventID=$($e.Id) Log=$log Provider=$($e.ProviderName)"
      }
    }
  }
  if ($batch.Count -gt 0) {
    $body = ($batch | ConvertTo-Json -Depth 4 -Compress)
    if ($batch.Count -eq 1) { $body = "[$body]" }   # keep it an array
    try {
      $resp = Invoke-RestMethod -Uri $ingest -Method Post -Headers $headers `
                -ContentType "application/json" -Body $body
      Write-Host ("{0}  sent {1}, stored {2}, alerts {3}" -f (Get-Date -Format "HH:mm:ss"), $batch.Count, $resp.events, $resp.alerts)
    } catch {
      Write-Warning ("Send failed: {0}" -f $_.Exception.Message)
    }
  }
  $since = Get-Date
  Start-Sleep -Seconds $IntervalSeconds
}
