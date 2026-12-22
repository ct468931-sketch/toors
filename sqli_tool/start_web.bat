@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" goto novenv

echo [1/4] stopping old webui processes...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object { $_.CommandLine -like '*webui.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1
timeout /t 1 /nobreak >nul

echo [2/4] starting detached server (no window, survives this console)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~dp0.venv\Scripts\python.exe' -ArgumentList 'webui.py' -WorkingDirectory '%~dp0' -WindowStyle Hidden"
timeout /t 4 /nobreak >nul

echo [3/4] checking port 8770...
netstat -ano | findstr ":8770" | findstr "LISTENING"
if errorlevel 1 goto failed

echo [4/4] opening browser...
start "" "http://127.0.0.1:8770/"

echo.
echo ============================================================
echo   OK  http://127.0.0.1:8770/
echo ============================================================
echo   This console can be closed. Server keeps running.
echo   To stop it later, run stop_web.bat
echo.
goto end

:failed
echo.
echo ============================================================
echo   FAILED: port 8770 is not listening
echo ============================================================
echo Run this to see the real error:
echo     .venv\Scripts\python.exe webui.py --selftest
echo.
echo log tail:
if exist "webui.log" type webui.log
goto end

:novenv
echo [!] .venv not found. Run bootstrap.ps1 first.

:end
echo.
pause
