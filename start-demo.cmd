@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" start.py --demo
) else (
    python start.py --demo
)
if errorlevel 1 (
    echo Demo startup failed. See the messages above.
    pause
    exit /b 1
)
