#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="${SRC_DIR:-/mnt/c/Users/Administrator/Desktop/doc/网络安全/prototype}"
DEPLOY_DIR="${DEPLOY_DIR:-$HOME/saml-blockchain-deploy}"
LOG_DIR="$DEPLOY_DIR/logs"
RUNTIME_DIR="$DEPLOY_DIR/runtime"

echo "=== [1/6] Syncing prototype source to $DEPLOY_DIR ==="
mkdir -p "$DEPLOY_DIR" "$LOG_DIR" "$RUNTIME_DIR/keys"
if [ -d "$DEPLOY_DIR/contracts/node_modules" ] && [ ! -L "$DEPLOY_DIR/contracts/node_modules" ]; then
  rm -rf "$DEPLOY_DIR/.cache_nm_node_modules"
  mv "$DEPLOY_DIR/contracts/node_modules" "$DEPLOY_DIR/.cache_nm_node_modules"
fi

for sub in backend contracts tests scripts; do
  rm -rf "$DEPLOY_DIR/${sub:?}"
  cp -r "$SRC_DIR/$sub" "$DEPLOY_DIR/$sub"
done
cp "$SRC_DIR/README.md" "$DEPLOY_DIR/README.md" 2>/dev/null || true

if [ -d "$DEPLOY_DIR/.cache_nm_node_modules" ]; then
  rm -rf "$DEPLOY_DIR/contracts/node_modules"
  mv "$DEPLOY_DIR/.cache_nm_node_modules" "$DEPLOY_DIR/contracts/node_modules"
fi

find "$DEPLOY_DIR/scripts" -type f -name "*.sh" -exec sed -i 's/\r$//' {} +
chmod +x "$DEPLOY_DIR/scripts/"*.sh

echo "=== [2/6] Stopping previous running services (if any) ==="
"$DEPLOY_DIR/scripts/stop_wsl.sh" || true

echo "=== [3/6] Installing Node/Hardhat dependencies & compiling contract ==="
cd "$DEPLOY_DIR/contracts"
if [ ! -f "node_modules/.installed" ]; then
  npm install --registry=https://registry.npmjs.org --no-audit --no-fund
  touch node_modules/.installed
fi
# Persist node_modules cache across future syncs
mkdir -p "$DEPLOY_DIR/backend/sp_gateway/static/vendor"
cp node_modules/ethers/dist/ethers.umd.min.js "$DEPLOY_DIR/backend/sp_gateway/static/vendor/ethers.umd.min.js"
mkdir -p "$SRC_DIR/backend/sp_gateway/static/vendor"
cp node_modules/ethers/dist/ethers.umd.min.js "$SRC_DIR/backend/sp_gateway/static/vendor/ethers.umd.min.js"

npx hardhat compile
npx hardhat test

echo "=== [4/6] Setting up Python virtualenv & dependencies ==="
cd "$DEPLOY_DIR"
UV_BIN="$HOME/.local/bin/uv"
if [ ! -x "$DEPLOY_DIR/.venv/bin/python" ]; then
  if [ -x "$UV_BIN" ]; then
    "$UV_BIN" venv "$DEPLOY_DIR/.venv"
  else
    python3 -m venv "$DEPLOY_DIR/.venv"
  fi
fi

if [ -x "$UV_BIN" ]; then
  "$UV_BIN" pip install --python "$DEPLOY_DIR/.venv/bin/python" -r "$DEPLOY_DIR/backend/requirements.txt"
else
  "$DEPLOY_DIR/.venv/bin/pip" install -r "$DEPLOY_DIR/backend/requirements.txt"
fi

echo "=== [5/6] Starting Hardhat EVM Node (8545) and deploying IdentityAnchorAuth ==="
cd "$DEPLOY_DIR/contracts"
setsid -f ./node_modules/.bin/hardhat node --hostname 0.0.0.0 --port 8545 </dev/null >"$LOG_DIR/hardhat.log" 2>&1

for i in $(seq 1 30); do
  if curl -s -X POST http://127.0.0.1:8545 -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' | grep -q '"result"'; then
    break
  fi
  sleep 1
done
pgrep -fn "hardhat node --hostname 0.0.0.0 --port 8545" > "$LOG_DIR/hardhat.pid" || true

DEPLOYMENT_OUT="$RUNTIME_DIR/deployment.json" npx hardhat run scripts/deploy.js --network localhost

echo "=== [6/6] Starting IdP (8001) and SP Gateway (8000) ==="
cd "$DEPLOY_DIR"
export PYTHONPATH="$DEPLOY_DIR"
export RUNTIME_DIR="$RUNTIME_DIR"
export DEPLOYMENT_PATH="$RUNTIME_DIR/deployment.json"
export LDAP_DB_PATH="$RUNTIME_DIR/ldap_directory.db"
export BENCHMARK_OUT_PATH="$RUNTIME_DIR/benchmark_results.json"

setsid -f "$DEPLOY_DIR/.venv/bin/uvicorn" backend.idp.app:app --host 0.0.0.0 --port 8001 \
  </dev/null >"$LOG_DIR/idp.log" 2>&1
pgrep -fn "backend.idp.app:app" > "$LOG_DIR/idp.pid" || true

setsid -f "$DEPLOY_DIR/.venv/bin/uvicorn" backend.sp_gateway.app:app --host 0.0.0.0 --port 8000 \
  </dev/null >"$LOG_DIR/sp_gateway.log" 2>&1
pgrep -fn "backend.sp_gateway.app:app" > "$LOG_DIR/sp_gateway.pid" || true

for port in 8001 8000; do
  ok=0
  for i in $(seq 1 30); do
    if curl -sf "http://127.0.0.1:$port/health" >/dev/null 2>&1; then
      ok=1
      break
    fi
    sleep 1
  done
  if [ "$ok" -ne 1 ]; then
    echo "ERROR: Service on port $port failed to start. Check logs in $LOG_DIR"
    tail -n 30 "$LOG_DIR/"*.log || true
    exit 1
  fi
done

echo "=== Deploy complete ==="

echo ""
echo "=========================================================="
echo " 部署完成 (WSL Ubuntu)"
echo " Web UI / SP Gateway : http://localhost:8000"
echo " SAML + LDAP IdP     : http://localhost:8001"
echo " Hardhat EVM RPC     : http://127.0.0.1:8545"
echo " Deployment Metadata : $RUNTIME_DIR/deployment.json"
echo " Logs                : $LOG_DIR/"
echo "=========================================================="
