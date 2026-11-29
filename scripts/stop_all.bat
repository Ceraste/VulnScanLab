@echo off
REM Stop VulnScanLab services and free ports 5000 / 8010.
REM Keep this file ASCII-only: changing codepage mid-file corrupts cmd parsing.
setlocal
cd /d "%~dp0.."
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop_all.ps1" %*
set RC=%ERRORLEVEL%
if %RC%==0 (
  echo [done] services stopped, ports released.
) else (
  echo [warn] some ports are still in use, see messages above.
)
endlocal & exit /b %RC%
