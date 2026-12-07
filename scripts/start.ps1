param([ValidateSet('stdlib','fastapi')][string]$Transport='stdlib',[int]$Port=8000)
$ErrorActionPreference='Stop'
$ProjectRoot=Split-Path $PSScriptRoot -Parent
Set-Location -LiteralPath $ProjectRoot
New-Item -ItemType Directory -Path '.runtime','data','.runtime\temp' -Force | Out-Null
$env:TEMP=Join-Path $ProjectRoot '.runtime\temp'
$env:TMP=$env:TEMP
$TokenFile=Join-Path $ProjectRoot '.runtime\api-token.txt'
if (!(Test-Path -LiteralPath $TokenFile)) {
    $SecretBytes=New-Object byte[] 32
    $Rng=[System.Security.Cryptography.RandomNumberGenerator]::Create()
    $Rng.GetBytes($SecretBytes)
    $Rng.Dispose()
    [Convert]::ToBase64String($SecretBytes) | Set-Content -LiteralPath $TokenFile -NoNewline
}
$env:SENTINEL_API_TOKEN=(Get-Content -LiteralPath $TokenFile -Raw).Trim()
$env:SENTINEL_DB=Join-Path $ProjectRoot 'data\sentinel.db'
$PythonExe=Join-Path $ProjectRoot '.venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $PythonExe)) { $PythonExe='python' }
Write-Host "Dashboard: http://127.0.0.1:$Port"
Write-Host "Local token file: $TokenFile (keep private)"
if ($Transport -eq 'fastapi') { & $PythonExe -m uvicorn app.main:app --host 127.0.0.1 --port $Port }
else { & $PythonExe -m app.server --port $Port }
