#!/usr/bin/env bash
set -euo pipefail

DEPLOY_DIR="${DEPLOY_DIR:-$HOME/saml-blockchain-deploy}"
LOG_DIR="$DEPLOY_DIR/logs"

for name in sp_gateway idp hardhat; do
  pidfile="$LOG_DIR/$name.pid"
  if [ -f "$pidfile" ]; then
    pid=$(cat "$pidfile" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      echo "Stopping $name (PID $pid)..."
      kill "$pid" 2>/dev/null || true
      sleep 1
      kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$pidfile"
  fi
done

pkill -f "hardhat node --hostname 0.0.0.0 --port 8545" 2>/dev/null || true
pkill -f "backend.idp.app:app" 2>/dev/null || true
pkill -f "backend.sp_gateway.app:app" 2>/dev/null || true
echo "All prototype services stopped."
