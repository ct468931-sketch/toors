# Create venv and install dependencies (Windows PowerShell)
# NOTE: keep this file ASCII-only. PowerShell 5.1 reads .ps1 as ANSI when the
# file has no BOM, so non-ASCII text inside a UTF-8 script turns into mojibake.
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
Write-Host "[*] workdir: $root"

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    throw 'python not found. Install Python 3.9+ and add it to PATH first.'
}
Write-Host "[*] Python: $((& python --version 2>&1) -join ' ')"

$venvPython = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPython)) {
    Write-Host '[+] creating virtualenv .venv ...'
    & python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'failed to create virtualenv' }
}
else {
    Write-Host '[*] virtualenv already exists, skip'
}

Write-Host '[+] installing requirements ...'
& $venvPython -m pip install --upgrade pip --quiet
& $venvPython -m pip install -r (Join-Path $root 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'failed to install requirements' }

Write-Host '[+] smoke test ...'
& $venvPython -c "import requests, sys; print('    python', sys.version.split()[0], '| requests', requests.__version__)"
if ($LASTEXITCODE -ne 0) { throw 'failed to import requests' }

Write-Host ''
Write-Host '[+] environment ready. Examples:'
Write-Host '    .\.venv\Scripts\python.exe sqli.py --level all'
Write-Host '    .\.venv\Scripts\python.exe brute.py'
Write-Host '    .\.venv\Scripts\python.exe webui.py --open'
