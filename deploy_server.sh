#!/bin/sh
set -e
PORT="${1:-4323}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "[*] Ensuring LuaJIT is installed..."
if ! command -v luajit >/dev/null 2>&1; then
    if command -v apk >/dev/null 2>&1; then
        apk update && apk add --no-cache luajit
    elif command -v apt-get >/dev/null 2>&1; then
        apt-get update && apt-get install -y luajit
    else
        echo "[ERROR] Unsupported package manager; please install luajit manually."
        exit 1
    fi
fi

echo "[*] Stopping any existing masque-relay LuaJIT instance..."
pkill -f "luajit.*server.lua" || true

echo "[*] Starting masque-relay on UDP port $PORT..."
cd "$SCRIPT_DIR"
nohup luajit server.lua "$PORT" > /var/log/wme-relay.log 2>&1 &
sleep 1
ps aux | grep "server.lua" | grep -v grep || true
echo "[*] Live log (/var/log/wme-relay.log):"
cat /var/log/wme-relay.log
