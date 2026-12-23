@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PY_EXE="

if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -c "import fastapi, uvicorn, qrcode, sklearn" >nul 2>&1
    if not errorlevel 1 set "PY_EXE=.venv\Scripts\python.exe"
)

if not defined PY_EXE if exist "%LOCALAPPDATA%\Python\bin\python.exe" (
    "%LOCALAPPDATA%\Python\bin\python.exe" -c "import fastapi, uvicorn, qrcode, sklearn" >nul 2>&1
    if not errorlevel 1 set "PY_EXE=%LOCALAPPDATA%\Python\bin\python.exe"
)

if not defined PY_EXE if exist "%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe" (
    "%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe" -c "import fastapi, uvicorn, qrcode, sklearn" >nul 2>&1
    if not errorlevel 1 set "PY_EXE=%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe"
)

if not defined PY_EXE (
    python -c "import fastapi, uvicorn, qrcode, sklearn" >nul 2>&1
    if not errorlevel 1 set "PY_EXE=python"
)

if not defined PY_EXE (
    echo [ERROR] No working Python environment with Honeynet dependencies ^(fastapi, uvicorn, qrcode, scikit-learn^) was found.
    echo         Repair .venv or run: python -m pip install -r requirements.in
    exit /b 1
)

where npm.cmd >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Node.js ^(npm.cmd^) is required but was not found on PATH.
    exit /b 1
)

if not exist "frontend\node_modules" (
    echo [ERROR] Frontend dependencies are missing. Run: npm.cmd --prefix frontend ci
    exit /b 1
)

echo [Honeynet] Launching with Python: %PY_EXE%
"%PY_EXE%" start.py %*
if errorlevel 1 (
    echo.
    echo [ERROR] Honeynet startup failed. Review the diagnostics above.
    exit /b 1
)
