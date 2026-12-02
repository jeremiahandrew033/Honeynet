@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" start.py
) else (
    python start.py
)
if errorlevel 1 (
    echo.
    echo Startup failed. See the messages above.
    pause
    exit /b 1
)
