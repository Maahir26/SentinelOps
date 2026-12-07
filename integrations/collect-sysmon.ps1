param([string]$Url='http://127.0.0.1:8000',[int]$MaxEvents=1000,[switch]$Replay,[string]$XmlFile)
$ErrorActionPreference='Stop'
if ($Url -notmatch '^http://(127\.0\.0\.1|localhost):\d+$') { throw 'Loopback URL required' }
$ProjectRoot=Split-Path $PSScriptRoot -Parent
if (!$env:SENTINEL_API_TOKEN) { $env:SENTINEL_API_TOKEN=(Get-Content (Join-Path $ProjectRoot '.runtime\api-token.txt') -Raw).Trim() }
$Headers=@{Authorization="Bearer $env:SENTINEL_API_TOKEN"}
if ($XmlFile) {
    if (!$Replay) { throw 'XML file input must be labelled Replay' }
    $Body=@{xml=(Get-Content -LiteralPath $XmlFile -Raw); replay=$true} | ConvertTo-Json -Depth 10
    Invoke-RestMethod "$Url/api/integrations/sysmon" -Method Post -Headers $Headers -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($Body))
    exit
}
# No installation or auditing policy changes. Read only an already enabled Sysmon channel.
$StateFile=Join-Path $ProjectRoot 'data\sysmon-bookmark.json'
$LastRecord=0L
if (Test-Path -LiteralPath $StateFile) { $LastRecord=[long](Get-Content $StateFile -Raw | ConvertFrom-Json).RecordId }
$Latest=Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1
if ($Latest.RecordId -lt $LastRecord) { throw 'Sysmon log was reset; archive the bookmark before restarting collection' }
$Query="*[System[(EventID=1 or EventID=3 or EventID=11) and EventRecordID > $LastRecord]]"
$Events=Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath $Query -Oldest -MaxEvents $MaxEvents
foreach ($Event in $Events) {
    $Body=@{xml=$Event.ToXml(); replay=[bool]$Replay} | ConvertTo-Json -Depth 10
    $Result=Invoke-RestMethod "$Url/api/integrations/sysmon" -Method Post -Headers $Headers -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($Body))
    @{RecordId=$Event.RecordId; Time=$Event.TimeCreated.ToUniversalTime().ToString('o')} | ConvertTo-Json | Set-Content -LiteralPath "$StateFile.tmp"
    Move-Item -LiteralPath "$StateFile.tmp" -Destination $StateFile -Force
    $Result
}
