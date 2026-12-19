#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/opt/digital-black-box-agent"
STATE_DIR="/var/lib/digital-black-box-agent"
CONFIG="$APP_DIR/config.json"
SERVICE="digital-black-box-agent.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMON_SRC="$(cd "$SCRIPT_DIR/.." && pwd)/common.py"

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "Run this installer with sudo/root."
  exit 1
fi

mkdir -p "$APP_DIR" "$STATE_DIR"
install -m 0755 "$SCRIPT_DIR/linux_collector.py" "$APP_DIR/linux_collector.py"
install -m 0755 "$SCRIPT_DIR/enroll.py" "$APP_DIR/enroll.py"
install -m 0644 "$COMMON_SRC" "$APP_DIR/common.py"

if [[ ! -f "$CONFIG" ]]; then
  echo "This Linux device is not linked yet."
  read -r -p "Digital Black Box URL (example https://blackbox.example.com): " SERVER_URL
  read -r -p "Enrollment token (DBB-...): " TOKEN
  if [[ -z "$SERVER_URL" || -z "$TOKEN" ]]; then
    echo "Server URL and enrollment token are required."
    exit 1
  fi
  python3 "$APP_DIR/enroll.py" --server-url "$SERVER_URL" --token "$TOKEN" --config "$CONFIG"
else
  echo "Existing enrollment found. Updating agent code without changing credentials."
fi

chmod 600 "$CONFIG"
cat > "/etc/systemd/system/$SERVICE" <<EOF
[Unit]
Description=Digital Black Box Linux Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $APP_DIR/linux_collector.py $CONFIG
Restart=always
RestartSec=10
WorkingDirectory=$APP_DIR
StateDirectory=digital-black-box-agent
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=$APP_DIR $STATE_DIR

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "$SERVICE"
systemctl restart "$SERVICE"
echo
echo "Digital Black Box Linux Agent installed/updated."
systemctl --no-pager --full status "$SERVICE" || true
