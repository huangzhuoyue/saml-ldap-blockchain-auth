# Enhanced SAML/LDAP + Blockchain Authentication System Prototype

English | [简体中文](README_CN.md)

## Overview

A four-layer enhanced enterprise authentication prototype combining **SAML 2.0**, **LDAP directory simulation**, and **EVM smart contracts** (Hardhat local sample chain). This repository contains only the core source code, local sample blockchain (`contracts/`), deployment scripts, and automated tests.

---

## Architecture

1. **Blockchain Trust Anchor Layer (`contracts/`)**
   - Solidity `^0.8.20` smart contract: [`IdentityAnchorAuth.sol`](contracts/contracts/IdentityAnchorAuth.sol).
   - Stores only salted identity hash commitments `H_id = Keccak256(DN | UID | Salt_org)` mapped to non-custodial wallet addresses on-chain—never plaintext PII.
   - Provides zero-gas read-only signature verification (`verifyLoginSignature`) and replay-protected on-chain audit logging (`verifyAndAuditLogin`).
2. **Traditional Federated Identity Layer (`backend/idp/`)**
   - SQLite-backed LDAP directory simulation with `PBKDF2-HMAC-SHA256` (10,000 iterations) in `backend/common/ldap_store.py`.
   - SAML 2.0 Identity Provider (`backend/idp/app.py`, port `8001`) using `lxml` Exclusive C14N and RSA-2048/SHA-256 assertion signing.
3. **Enhanced Authentication Gateway Layer (`backend/sp_gateway/`)**
   - SAML Assertion Consumer Service (ACS) with XSW/XXE-hardened parsing, 128-bit random Nonce, and 120s TTL replay protection.
   - Generates EIP-4361 (SIWE) challenges and verifies bound wallet signatures against the `IdentityAnchorAuth` contract (`backend/sp_gateway/app.py`, port `8000`).
4. **Interactive Frontend & Local Non-Custodial Wallet Layer (`backend/sp_gateway/static/`)**
   - Bundles local `ethers.js` (`static/vendor/ethers.umd.min.js`) for a 7-step enhanced login walkthrough, interactive attack/defense lab (`TC-01` ~ `TC-06`), on-chain identity governance, and benchmark visualization.

---

## Project Structure

```text
.
├── backend/                  # FastAPI services (IdP on :8001 & SP Gateway on :8000)
│   ├── common/               # Config, crypto utils, LDAP store, SAML engine
│   ├── idp/                  # SAML 2.0 + LDAP Identity Provider
│   ├── sp_gateway/           # Enhanced SP Gateway, Nonce store, Web3 client & Web UI
│   └── requirements.txt      # Python dependencies
├── contracts/                # Hardhat sample blockchain & IdentityAnchorAuth contract
│   ├── contracts/            # IdentityAnchorAuth.sol
│   ├── scripts/              # deploy.js (outputs runtime/deployment.json)
│   ├── test/                 # Contract unit tests
│   ├── hardhat.config.js
│   └── package.json
├── scripts/                  # WSL deployment & lifecycle management scripts
├── tests/                    # End-to-end security tests & performance benchmarks
├── README.md                 # Documentation (English)
└── README_CN.md              # Documentation (Simplified Chinese)
```

---

## Quick Start

### Prerequisites

- **Python**: `3.10+`
- **Node.js & npm**: `Node.js 18+` (for Hardhat local EVM sample chain)

---

### Linux Quick Start

#### Option A: Native Linux (4-Step Manual Launch)

**1. Clone & install Python dependencies**

```bash
git clone https://github.com/huangzhuoyue/saml-ldap-blockchain-auth.git
cd saml-ldap-blockchain-auth

python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
```

**2. Compile, test & start the local Hardhat sample chain (Terminal 1)**

```bash
cd contracts
npm install
npx hardhat compile
npx hardhat test
npx hardhat node --hostname 127.0.0.1 --port 8545
```

**3. Deploy `IdentityAnchorAuth` to the local chain (Terminal 2)**

```bash
cd contracts
npx hardhat run scripts/deploy.js --network localhost
```

> This deploys the contract, binds demo identities (`alice`, `bob`, `dave`), and writes metadata/ABI to `runtime/deployment.json`.

**4. Start IdP and SP Gateway (Terminals 3 & 4, from repo root)**

Terminal 3 (IdP on `:8001`):

```bash
source .venv/bin/activate
PYTHONPATH=. uvicorn backend.idp.app:app --host 127.0.0.1 --port 8001
```

Terminal 4 (SP Gateway on `:8000`):

```bash
source .venv/bin/activate
PYTHONPATH=. uvicorn backend.sp_gateway.app:app --host 127.0.0.1 --port 8000
```

#### Option B: WSL (Ubuntu) One-Click Deployment

```bash
SRC_DIR="$(pwd)" bash scripts/deploy_wsl.sh
```

Manage WSL background services (`~/saml-blockchain-deploy` by default):

```bash
bash scripts/status_wsl.sh   # Check process status and /health endpoints
bash scripts/stop_wsl.sh     # Stop SP Gateway, IdP, and Hardhat node
```

---

### Windows Quick Start (PowerShell)

#### Option A: Native Windows PowerShell (No WSL Required)

**1. Clone & install Python dependencies**

```powershell
git clone https://github.com/huangzhuoyue/saml-ldap-blockchain-auth.git
cd saml-ldap-blockchain-auth

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
```

**2. Compile, test & start the local Hardhat sample chain (Window 1)**

```powershell
cd contracts
npm install
npx hardhat compile
npx hardhat test
npx hardhat node --hostname 127.0.0.1 --port 8545
```

**3. Deploy `IdentityAnchorAuth` to the local chain (Window 2)**

```powershell
cd contracts
npx hardhat run scripts/deploy.js --network localhost
```

**4. Start IdP and SP Gateway (Windows 3 & 4, from repo root)**

Window 3 (IdP on `:8001`):

```powershell
.\.venv\Scripts\Activate.ps1
$env:PYTHONPATH = "."
uvicorn backend.idp.app:app --host 127.0.0.1 --port 8001
```

Window 4 (SP Gateway on `:8000`):

```powershell
.\.venv\Scripts\Activate.ps1
$env:PYTHONPATH = "."
uvicorn backend.sp_gateway.app:app --host 127.0.0.1 --port 8000
```

#### Option B: Trigger WSL One-Click Deployment from Windows

```powershell
wsl -d Ubuntu -- bash -lc 'SRC_DIR="$(wslpath -a ".")" bash "$(wslpath -a "./scripts/deploy_wsl.sh")"'
```

---

### Access Endpoints

Once running, open in your browser:
- **SP Gateway Web UI**: `http://localhost:8000`
- **SAML + LDAP IdP SSO**: `http://localhost:8001/idp/sso`
- **Local Hardhat EVM RPC**: `http://127.0.0.1:8545`

---

## Demo Accounts

> **Security Notice**: All demo wallets below come from Hardhat's standard deterministic test mnemonic. Their private keys are publicly known—**strictly for local prototype demonstration and automated testing only; never use them on public mainnets or production environments.**

| UID | Password | On-Chain Status | Hardhat Test Wallet |
|---|---|---|---|
| `alice` | `Alice@2026!` | Anchored & Active | `#1` (`0x7099...79C8`) |
| `bob` | `Bob@2026!` | Anchored & Active | `#2` (`0x3C44...93BC`) |
| `dave` | `Dave@2026!` | Anchored & Active (for revocation demo) | `#4` (`0x15d3...6A65`) |
| `superadmin` | `Admin@2026!` | **Unanchored** (for Golden SAML / forgery interception) | None |

---

## Security Tests & Benchmarks

With Hardhat (`8545`), IdP (`8001`), and SP Gateway (`8000`) running:

- **End-to-End Security Suite (`tests/test_security_e2e.py`)**: covers `TC-01` (normal login), `TC-02` (nonce replay), `TC-03` (expired challenge), `TC-04` (LDAP compromise / unbound wallet), `TC-05` (Golden SAML / unanchored tampering), `TC-06` (on-chain revocation blocking), plus XML signature tampering rejection at ACS.
- **Performance Benchmark (`tests/benchmark.py`)**: per-stage micro-benchmark (`N=200`) and concurrency load tests (`10` ~ `200`).

**Linux:**

```bash
PYTHONPATH=. .venv/bin/pytest -v tests/test_security_e2e.py
PYTHONPATH=. .venv/bin/python tests/benchmark.py
```

**Windows (PowerShell):**

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\pytest.exe -v tests\test_security_e2e.py
.\.venv\Scripts\python.exe tests\benchmark.py
```
