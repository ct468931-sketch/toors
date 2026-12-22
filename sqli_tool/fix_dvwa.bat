@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo.
echo ============================================================
echo   DVWA ONE-CLICK FIX
echo   fix: security level reverts to impossible + CSRF token error
echo ============================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0fix_dvwa.ps1"
set RC=%ERRORLEVEL%

echo.
if "%RC%"=="0" (
    echo [OK] script finished, exit code 0
) else (
    echo [!] script exit code %RC% - read the messages above
)
echo.
pause
