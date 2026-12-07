param([Parameter(Mandatory=$true)][switch]$IsolatedGuestConfirmed)
$ErrorActionPreference='Stop'
if (!$IsolatedGuestConfirmed) { throw 'Run only in the approved isolated Windows lab guest' }
if (!(Get-Service Sysmon64 -ErrorAction SilentlyContinue) -and !(Get-Service Sysmon -ErrorAction SilentlyContinue)) { throw 'Sysmon must already be installed in the lab guest' }
$LabPath='A:\SentinelOpsLab'
New-Item -ItemType Directory -Path $LabPath -Force | Out-Null
$Marker='SentinelOps benign detection validation'
$Encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output '$Marker'"))
& powershell.exe -NoProfile -NonInteractive -EncodedCommand $Encoded
$Marker | Set-Content -LiteralPath (Join-Path $LabPath 'canary.txt')
Write-Host 'Benign encoded-command process and canary file created. Collect events and retain case exports to verify detection.'
