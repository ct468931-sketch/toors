@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" goto novenv

".venv\Scripts\python.exe" sqli.py %*
exit /b %ERRORLEVEL%

:novenv
echo [!] .venv not found
echo     run this first:
echo     powershell -ExecutionPolicy Bypass -File bootstrap.ps1
echo.
pause
exit /b 1
