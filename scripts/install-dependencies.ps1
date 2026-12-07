param()
$ErrorActionPreference='Stop'
$ProjectRoot=Split-Path $PSScriptRoot -Parent
Set-Location -LiteralPath $ProjectRoot
New-Item -ItemType Directory -Path '.runtime\temp','.runtime\pip-cache' -Force | Out-Null
$env:TEMP=Join-Path $ProjectRoot '.runtime\temp'
$env:TMP=$env:TEMP
$env:PIP_CACHE_DIR=Join-Path $ProjectRoot '.runtime\pip-cache'
if (!(Test-Path '.venv\Scripts\python.exe')) { python -m venv .venv; if ($LASTEXITCODE) { throw 'venv failed' } }
& .\.venv\Scripts\python.exe -m pip install --upgrade 'pip<25.1'
if ($LASTEXITCODE) { throw 'pip download failed; check session network permissions' }
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE) { throw 'Dependencies were not installed' }
& .\.venv\Scripts\python.exe -m pip freeze | Set-Content evidence\dependencies-installed.txt
