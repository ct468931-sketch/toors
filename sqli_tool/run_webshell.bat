@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" goto novenv

echo ============================================================
echo   DVWA WEBSHELL  -  local lab only
echo ============================================================
echo.
echo [1/2] deploy (upload module, low level)
".venv\Scripts\python.exe" webshell.py -a deploy -l low -m upload
if errorlevel 1 goto failed

echo.
echo [2/2] done. shell url and token are printed above.
goto end

:failed
echo.
echo [!] deploy failed. try medium:
echo     ".venv\Scripts\python.exe" webshell.py -a deploy -l medium -m upload
goto end

:novenv
echo [!] .venv not found

:end
echo.
pause
