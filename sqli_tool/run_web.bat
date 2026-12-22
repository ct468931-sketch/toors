@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" goto novenv

if exist "webui.log" del "webui.log" >nul 2>&1

echo ============================================================
echo   SQLi CONSOLE / Web UI launcher
echo ============================================================
echo   [*] starting server, KEEP THIS WINDOW OPEN
echo   [*] success = the line  address: http://127.0.0.1:8770/
echo   [*] if 8770 is busy it shifts to 8771, use the printed one
echo ============================================================
echo.

".venv\Scripts\python.exe" webui.py --open %*
set "RC=%ERRORLEVEL%"

echo.
echo ============================================================
echo   server exited, code = %RC%
if not "%RC%"=="0" goto failed
echo ============================================================
pause
exit /b 0

:failed
echo   STARTUP FAILED. webui.log content below:
echo   --------------------------------------------------------
if exist "webui.log" type "webui.log"
if not exist "webui.log" echo   (no log file was written)
echo   --------------------------------------------------------
echo   please copy the block above and report it.
echo ============================================================
pause
exit /b %RC%

:novenv
echo [!] .venv not found
echo     run this first:
echo     powershell -ExecutionPolicy Bypass -File bootstrap.ps1
echo.
pause
exit /b 1
