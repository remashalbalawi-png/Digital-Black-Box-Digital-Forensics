@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
title Digital Black Box - Windows

set "ROOT=%~dp0"
set "VENV_PY=%ROOT%backend\.venv\Scripts\python.exe"

cls
echo ==============================================================
echo            DIGITAL BLACK BOX - WINDOWS LAUNCHER
echo ==============================================================
echo This launcher is safe to run on first install or an existing PC.
echo It repairs missing project dependencies without deleting evidence.
echo Fresh databases also receive complete presentation/demo data.
echo.

rem ---------------------------------------------------------------
rem 1) Required platform tools
rem ---------------------------------------------------------------
where node >nul 2>&1
if errorlevel 1 (
  echo ERROR: Node.js is not installed or not in PATH.
  echo Install Node.js 20+ or 22 LTS, then run this file again.
  pause
  exit /b 1
)
where npm >nul 2>&1
if errorlevel 1 (
  echo ERROR: npm is not available.
  pause
  exit /b 1
)

for /f %%V in ('node -p "parseInt(process.versions.node.split('.')[0])"') do set "NODE_MAJOR=%%V"
if not defined NODE_MAJOR (
  echo ERROR: Could not read Node.js version.
  pause
  exit /b 1
)
if %NODE_MAJOR% LSS 20 (
  echo ERROR: Node.js 20 or newer is required. Current major: %NODE_MAJOR%
  pause
  exit /b 1
)

if not exist "%VENV_PY%" (
  echo [1/6] Creating Python virtual environment...
  where py >nul 2>&1
  if not errorlevel 1 (
    py -m venv "%ROOT%backend\.venv"
  ) else (
    where python >nul 2>&1
    if errorlevel 1 (
      echo ERROR: Python 3 is not installed or not in PATH.
      echo Install Python 3.11+ and run this file again.
      pause
      exit /b 1
    )
    python -m venv "%ROOT%backend\.venv"
  )
  if errorlevel 1 (
    echo ERROR: Could not create backend\.venv.
    pause
    exit /b 1
  )
  set "NEW_VENV=1"
) else (
  echo [1/6] Python virtual environment found.
  set "NEW_VENV=0"
)

rem ---------------------------------------------------------------
rem 2) Python dependencies - install only when missing/broken
rem ---------------------------------------------------------------
"%VENV_PY%" -c "import fastapi,uvicorn,sqlalchemy,pymysql,jwt,argon2,alembic,pydantic_settings" >nul 2>&1
if errorlevel 1 (
  echo [2/6] Installing or repairing Python dependencies...
  "%VENV_PY%" -m pip install --upgrade pip
  "%VENV_PY%" -m pip install -r "%ROOT%backend\requirements.txt"
  if errorlevel 1 (
    echo ERROR: Python dependency installation failed.
    pause
    exit /b 1
  )
) else (
  echo [2/6] Python dependencies OK.
)

rem ---------------------------------------------------------------
rem 3) Frontend dependencies - install only when missing/broken
rem ---------------------------------------------------------------
cd /d "%ROOT%frontend"
if not exist node_modules (
  echo [3/6] Installing frontend packages...
  call npm ci
  if errorlevel 1 call npm install
  if errorlevel 1 (
    echo ERROR: Frontend package installation failed.
    pause
    exit /b 1
  )
) else (
  call npm ls --depth=0 >nul 2>&1
  if errorlevel 1 (
    echo [3/6] Repairing frontend packages...
    call npm install
    if errorlevel 1 (
      echo ERROR: Frontend package repair failed.
      pause
      exit /b 1
    )
  ) else (
    echo [3/6] Frontend packages OK.
  )
)

rem ---------------------------------------------------------------
rem 4) DB/.env/bootstrap/admin. Idempotent on existing installations.
rem ---------------------------------------------------------------
echo [4/6] Checking database schema, migrations, defaults and presentation data...
cd /d "%ROOT%backend"
"%VENV_PY%" bootstrap_system.py
if errorlevel 1 (
  echo.
  echo ERROR: Database/bootstrap check failed.
  echo Make sure MySQL is running and backend\.env has valid credentials.
  pause
  exit /b 1
)

rem ---------------------------------------------------------------
rem 5) Build frontend
rem ---------------------------------------------------------------
echo [5/6] Building React frontend...
cd /d "%ROOT%frontend"
call npm run build
if errorlevel 1 (
  echo ERROR: Frontend build failed.
  pause
  exit /b 1
)

rem Best-effort LAN firewall rule. Failure is non-fatal.
netsh advfirewall firewall show rule name="Digital Black Box 8000" >nul 2>&1
if errorlevel 1 (
  net session >nul 2>&1
  if not errorlevel 1 (
    netsh advfirewall firewall add rule name="Digital Black Box 8000" dir=in action=allow protocol=TCP localport=8000 remoteip=localsubnet >nul 2>&1
  )
)

rem ---------------------------------------------------------------
rem 6) Start application
rem ---------------------------------------------------------------
echo [6/6] Starting Digital Black Box...
echo.
echo ==============================================================
echo Digital Black Box
 echo Local URL:  http://127.0.0.1:8000
 echo Health:     http://127.0.0.1:8000/api/v1/health
 echo API Docs:   http://127.0.0.1:8000/docs
 echo Stop:       CTRL+C
 echo ==============================================================
echo.
cd /d "%ROOT%backend"
"%VENV_PY%" run_server.py

echo.
echo Digital Black Box stopped.
pause
exit /b 0
