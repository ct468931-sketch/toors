@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo stopping webui processes...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object { $_.CommandLine -like '*webui.py*' } | ForEach-Object { Write-Host ('  killed pid ' + $_.ProcessId); Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"

echo.
echo port 8770 after stop:
netstat -ano | findstr ":8770"
echo.
pause
