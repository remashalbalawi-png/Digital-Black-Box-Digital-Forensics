#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
VENV_PY="$ROOT/backend/.venv/bin/python"

log() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

log "=============================================================="
log "            DIGITAL BLACK BOX - UBUNTU LAUNCHER"
log "=============================================================="
log "This launcher is safe for first install or an existing server."
log "It repairs missing project dependencies without deleting evidence."
log "Fresh databases also receive complete presentation/demo data."
log ""

# -----------------------------------------------------------------
# 1) Platform prerequisites. Best-effort apt installation on Ubuntu.
# -----------------------------------------------------------------
if ! command -v python3 >/dev/null 2>&1; then
  command -v apt-get >/dev/null 2>&1 || fail "python3 is required."
  log "[1/6] Installing Python 3..."
  sudo apt-get update
  sudo apt-get install -y python3 python3-venv python3-pip
fi

if ! python3 -m venv --help >/dev/null 2>&1; then
  command -v apt-get >/dev/null 2>&1 || fail "python3-venv is required."
  sudo apt-get update
  sudo apt-get install -y python3-venv python3-pip
fi

need_node=0
if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  need_node=1
else
  node_major="$(node -p "parseInt(process.versions.node.split('.')[0])")"
  if [ "$node_major" -lt 20 ]; then need_node=1; fi
fi

if [ "$need_node" -eq 1 ]; then
  command -v apt-get >/dev/null 2>&1 || fail "Node.js 20+ and npm are required."
  command -v curl >/dev/null 2>&1 || { sudo apt-get update; sudo apt-get install -y curl ca-certificates; }
  log "[1/6] Installing Node.js 22 LTS..."
  curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
  sudo apt-get install -y nodejs
fi

# If this is a brand-new local Ubuntu deployment, make sure MySQL exists.
# Existing/remote DB setups are preserved and handled through backend/.env.
if [ ! -f backend/.env ] && ! command -v mysql >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    log "[1/6] Installing MySQL server for first local deployment..."
    sudo apt-get update
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y mysql-server
    sudo systemctl enable --now mysql >/dev/null 2>&1 || true
  fi
fi

if [ ! -x "$VENV_PY" ]; then
  log "[1/6] Creating Python virtual environment..."
  python3 -m venv backend/.venv
  NEW_VENV=1
else
  log "[1/6] Python virtual environment found."
  NEW_VENV=0
fi

# -----------------------------------------------------------------
# 2) Python dependencies
# -----------------------------------------------------------------
if ! "$VENV_PY" -c 'import fastapi,uvicorn,sqlalchemy,pymysql,jwt,argon2,alembic,pydantic_settings' >/dev/null 2>&1; then
  log "[2/6] Installing or repairing Python dependencies..."
  "$VENV_PY" -m pip install --upgrade pip
  "$VENV_PY" -m pip install -r backend/requirements.txt
else
  log "[2/6] Python dependencies OK."
fi

# -----------------------------------------------------------------
# Optional automatic local MySQL application account on fresh Ubuntu.
# This avoids relying on root password authentication when root uses socket auth.
# -----------------------------------------------------------------
if [ ! -f backend/.env ] && command -v mysql >/dev/null 2>&1 && sudo mysql -Nse 'SELECT 1' >/dev/null 2>&1; then
  DBB_APP_DB_PASSWORD="$($VENV_PY -c 'import secrets; print(secrets.token_urlsafe(24))')"
  sudo mysql <<SQL
CREATE DATABASE IF NOT EXISTS digital_black_box CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'dbb_app'@'localhost' IDENTIFIED BY '${DBB_APP_DB_PASSWORD}';
ALTER USER 'dbb_app'@'localhost' IDENTIFIED BY '${DBB_APP_DB_PASSWORD}';
GRANT ALL PRIVILEGES ON digital_black_box.* TO 'dbb_app'@'localhost';
CREATE USER IF NOT EXISTS 'dbb_app'@'127.0.0.1' IDENTIFIED BY '${DBB_APP_DB_PASSWORD}';
ALTER USER 'dbb_app'@'127.0.0.1' IDENTIFIED BY '${DBB_APP_DB_PASSWORD}';
GRANT ALL PRIVILEGES ON digital_black_box.* TO 'dbb_app'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL
  export DBB_DB_HOST="127.0.0.1"
  export DBB_DB_PORT="3306"
  export DBB_DB_NAME="digital_black_box"
  export DBB_DB_USER="dbb_app"
  export DBB_DB_PASSWORD="$DBB_APP_DB_PASSWORD"
  export DBB_APP_HOST="0.0.0.0"
  log "[setup] Created a dedicated local MySQL account for Digital Black Box."
fi

# -----------------------------------------------------------------
# 3) Frontend dependencies
# -----------------------------------------------------------------
cd "$ROOT/frontend"
if [ ! -d node_modules ]; then
  log "[3/6] Installing frontend packages..."
  npm ci || npm install
elif ! npm ls --depth=0 >/dev/null 2>&1; then
  log "[3/6] Repairing frontend packages..."
  npm install
else
  log "[3/6] Frontend packages OK."
fi

# -----------------------------------------------------------------
# 4) DB/.env/bootstrap/admin. Idempotent on existing installations.
# -----------------------------------------------------------------
log "[4/6] Checking database schema, migrations, defaults and presentation data..."
cd "$ROOT/backend"
"$VENV_PY" bootstrap_system.py

# -----------------------------------------------------------------
# 5) Build frontend
# -----------------------------------------------------------------
log "[5/6] Building React frontend..."
cd "$ROOT/frontend"
npm run build

# Best-effort UFW opening for LAN/host access when UFW is active.
if command -v ufw >/dev/null 2>&1 && sudo ufw status 2>/dev/null | grep -q '^Status: active'; then
  sudo ufw allow 8000/tcp >/dev/null 2>&1 || true
fi

# -----------------------------------------------------------------
# 6) Start application
# -----------------------------------------------------------------
log "[6/6] Starting Digital Black Box..."
log ""
log "=============================================================="
log "Digital Black Box"
log "Local URL:  http://127.0.0.1:8000"
log "Health:     http://127.0.0.1:8000/api/v1/health"
log "API Docs:   http://127.0.0.1:8000/docs"
log "Stop:       CTRL+C"
log "=============================================================="
log ""
cd "$ROOT/backend"
exec "$VENV_PY" run_server.py
