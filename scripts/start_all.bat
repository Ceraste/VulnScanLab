@echo off
REM Start VulnScanLab: lab :5000, API+frontend :8010, worker.
REM Port 8000 is often taken by other apps, this project uses 8010.
setlocal
cd /d "%~dp0.."
set PY=%~dp0..\.venv\Scripts\python.exe

if not exist "%PY%" (
  echo [error] venv not found: %PY%
  echo Create it first: python -m venv .venv  and install backend\requirements.txt
  exit /b 1
)

echo Starting lab :5000 / API :8010 / worker ...
start "VulnScanLab-lab"    cmd /k ""%PY%" -m uvicorn lab.app:app --host 127.0.0.1 --port 5000 --log-level warning"
start "VulnScanLab-api"    cmd /k "cd /d "%~dp0..\backend" && "%PY%" -m uvicorn app.main:app --host 127.0.0.1 --port 8010 --log-level warning"
start "VulnScanLab-worker" cmd /k "cd /d "%~dp0..\backend" && "%PY%" -m app.worker"

echo.
echo   lab       http://127.0.0.1:5000/
echo   frontend  http://127.0.0.1:8010/app/
echo   api docs  http://127.0.0.1:8010/docs
echo.
echo Stop and free ports: scripts\stop_all.bat
endlocal
