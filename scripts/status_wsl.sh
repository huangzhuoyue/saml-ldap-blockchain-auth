#!/usr/bin/env bash
set -euo pipefail

DEPLOY_DIR="${DEPLOY_DIR:-$HOME/saml-blockchain-deploy}"
LOG_DIR="$DEPLOY_DIR/logs"

echo "=== Process Status ==="
for name in hardhat idp sp_gateway; do
  pidfile="$LOG_DIR/$name.pid"
  if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
    echo "$name: RUNNING (PID $(cat "$pidfile"))"
  else
    echo "$name: STOPPED"
  fi
done

echo ""
echo "=== Endpoint Health ==="
curl -s http://127.0.0.1:8001/health && echo "" || echo "IdP 8001 unreachable"
curl -s http://127.0.0.1:8000/health && echo "" || echo "SP 8000 unreachable"
curl -s -X POST http://127.0.0.1:8545 -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' && echo "" || echo "Hardhat 8545 unreachable"
