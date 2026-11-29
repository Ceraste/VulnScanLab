@echo off
REM Reset scanner data to a first-run state: stop services, delete DB and artifacts.
setlocal
cd /d "%~dp0.."
set PY=%~dp0..\.venv\Scripts\python.exe
"%PY%" "%~dp0reset_data.py" %*
set RC=%ERRORLEVEL%
endlocal & exit /b %RC%
