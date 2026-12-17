# 基于 SAML/LDAP 与区块链的增强型安全登录系统原型

[English](README.md) | 简体中文

## 项目简介

本项目是一个融合 **SAML 2.0**、**LDAP 目录仿真** 与 **EVM 智能合约（Hardhat 本地示例链）** 的四层增强型企业身份认证原型系统。本仓库仅保留核心原型代码、本地示例链工程（`contracts/`）、部署脚本与自动化测试代码。

---

## 系统四层架构

1. **区块链信任锚定层 (`contracts/`)**
   - 基于 Solidity `^0.8.20` 编写的智能合约 [`IdentityAnchorAuth.sol`](contracts/contracts/IdentityAnchorAuth.sol)。
   - 链上仅存储加盐身份哈希承诺 `H_id = Keccak256(DN | UID | Salt_org)` 与非托管钱包地址映射，不存储任何明文个人信息（PII）。
   - 提供零 Gas 只读签名校验（`verifyLoginSignature`）与带防重放保护的链上登录审计（`verifyAndAuditLogin`）。
2. **传统联邦身份层 (`backend/idp/`)**
   - 基于 SQLite + `PBKDF2-HMAC-SHA256`（10,000 轮迭代）的 LDAP 目录仿真（`backend/common/ldap_store.py`）。
   - 基于 `lxml` Exclusive C14N 与 RSA-2048/SHA-256 签名的 SAML 2.0 IdP 服务（`backend/idp/app.py`，默认端口 `8001`）。
3. **增强型认证网关层 (`backend/sp_gateway/`)**
   - 实现抗 XSW/XXE 解析的 SAML 断言消费端（ACS），内置 128-bit 随机 Nonce 与 120s TTL 过期防重放机制。
   - 生成 EIP-4361 (SIWE) 签名挑战并调用 Web3 接口向 `IdentityAnchorAuth` 合约完成链上状态与钱包签名双重校验（`backend/sp_gateway/app.py`，默认端口 `8000`）。
4. **用户交互与本地非托管钱包层 (`backend/sp_gateway/static/`)**
   - 内嵌本地 `ethers.js`（`static/vendor/ethers.umd.min.js`），提供 7 步增强登录流程演示、6 类攻防安全实验台（`TC-01` ~ `TC-06`）、链上身份治理面板与基准测试可视化界面。

---

## 目录结构

```text
.
├── backend/                  # FastAPI 后端服务（IdP :8001 与 SP Gateway :8000）
│   ├── common/               # 配置、密码学工具、LDAP 存储仿真、SAML 引擎
│   ├── idp/                  # SAML 2.0 + LDAP 身份提供方 (IdP)
│   ├── sp_gateway/           # 增强型 SP 认证网关、Nonce 存储、Web3 客户端与前端界面
│   └── requirements.txt      # Python 依赖清单
├── contracts/                # Hardhat 本地示例链与 IdentityAnchorAuth 智能合约
│   ├── contracts/            # IdentityAnchorAuth.sol
│   ├── scripts/              # deploy.js（部署后写入 runtime/deployment.json）
│   ├── test/                 # 合约单元测试
│   ├── hardhat.config.js
│   └── package.json
├── scripts/                  # WSL 一键部署、状态检查与停止脚本
├── tests/                    # 端到端安全测试与性能基准脚本
├── README.md                 # 英文说明文档
└── README_CN.md              # 简体中文说明文档
```

---

## 快速开始 (Quick Start)

### 环境要求

- **Python**：`3.10+`
- **Node.js & npm**：`Node.js 18+`（用于运行 Hardhat 本地 EVM 示例链）

---

### Linux 快速开始

#### 方式 A：原生 Linux（4 步手动启动）

**1. 克隆仓库并安装 Python 依赖**

```bash
git clone https://github.com/huangzhuoyue/saml-ldap-blockchain-auth.git
cd saml-ldap-blockchain-auth

python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
```

**2. 编译、测试并启动本地 Hardhat 示例链（终端 1）**

```bash
cd contracts
npm install
npx hardhat compile
npx hardhat test
npx hardhat node --hostname 127.0.0.1 --port 8545
```

**3. 部署 `IdentityAnchorAuth` 示例合约（终端 2）**

```bash
cd contracts
npx hardhat run scripts/deploy.js --network localhost
```

> 执行后将部署合约、自动绑定演示身份（`alice`、`bob`、`dave`），并将合约地址与 ABI 元数据写入 `runtime/deployment.json`。

**4. 启动 IdP 与 SP Gateway（终端 3 与 终端 4，均在仓库根目录执行）**

终端 3（启动 IdP，端口 `8001`）：

```bash
source .venv/bin/activate
PYTHONPATH=. uvicorn backend.idp.app:app --host 127.0.0.1 --port 8001
```

终端 4（启动 SP Gateway，端口 `8000`）：

```bash
source .venv/bin/activate
PYTHONPATH=. uvicorn backend.sp_gateway.app:app --host 127.0.0.1 --port 8000
```

#### 方式 B：WSL (Ubuntu) 一键部署脚本

```bash
SRC_DIR="$(pwd)" bash scripts/deploy_wsl.sh
```

常用运维命令（默认部署目录 `~/saml-blockchain-deploy`）：

```bash
bash scripts/status_wsl.sh   # 查看服务进程与 /health 健康检查
bash scripts/stop_wsl.sh     # 停止 SP Gateway、IdP 与 Hardhat 节点
```

---

### Windows 快速开始 (PowerShell)

#### 方式 A：原生 Windows PowerShell（无需 WSL）

**1. 克隆仓库并安装 Python 依赖**

```powershell
git clone https://github.com/huangzhuoyue/saml-ldap-blockchain-auth.git
cd saml-ldap-blockchain-auth

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
```

**2. 编译、测试并启动本地 Hardhat 示例链（窗口 1）**

```powershell
cd contracts
npm install
npx hardhat compile
npx hardhat test
npx hardhat node --hostname 127.0.0.1 --port 8545
```

**3. 部署 `IdentityAnchorAuth` 示例合约（窗口 2）**

```powershell
cd contracts
npx hardhat run scripts/deploy.js --network localhost
```

**4. 启动 IdP 与 SP Gateway（窗口 3 与 窗口 4，均在仓库根目录执行）**

窗口 3（启动 IdP，端口 `8001`）：

```powershell
.\.venv\Scripts\Activate.ps1
$env:PYTHONPATH = "."
uvicorn backend.idp.app:app --host 127.0.0.1 --port 8001
```

窗口 4（启动 SP Gateway，端口 `8000`）：

```powershell
.\.venv\Scripts\Activate.ps1
$env:PYTHONPATH = "."
uvicorn backend.sp_gateway.app:app --host 127.0.0.1 --port 8000
```

#### 方式 B：在 Windows 下调用 WSL 一键部署

```powershell
wsl -d Ubuntu -- bash -lc 'SRC_DIR="$(wslpath -a ".")" bash "$(wslpath -a "./scripts/deploy_wsl.sh")"'
```

---

### 服务访问地址

服务全部启动后，可在浏览器访问：
- **增强型登录原型主界面 (SP Gateway)**：`http://localhost:8000`
- **SAML + LDAP IdP 服务**：`http://localhost:8001/idp/sso`
- **本地 Hardhat EVM RPC**：`http://127.0.0.1:8545`

---

## 演示账号

> **安全提示**：以下测试钱包均来自 Hardhat 默认确定性测试助记词，私钥公开可见，**仅限本地原型演示与自动化测试使用，切勿用于任何真实主网或生产环境**。

| 账号 (UID) | 口令 | 链上状态 | 对应 Hardhat 测试钱包 |
|---|---|---|---|
| `alice` | `Alice@2026!` | 已锚定且激活 | `#1` (`0x7099...79C8`) |
| `bob` | `Bob@2026!` | 已锚定且激活 | `#2` (`0x3C44...93BC`) |
| `dave` | `Dave@2026!` | 已锚定且激活（用于吊销演示） | `#4` (`0x15d3...6A65`) |
| `superadmin` | `Admin@2026!` | **未上链锚定**（用于 Golden SAML / 篡改拦截演示） | 无 |

---

## 自动化安全测试与性能基准

在本地示例链（`8545`）、IdP（`8001`）和 SP Gateway（`8000`）均已启动后执行：

- **端到端安全测试 (`tests/test_security_e2e.py`)**：覆盖 `TC-01`（正常增强登录）、`TC-02`（Nonce 重放拦截）、`TC-03`（过期挑战拦截）、`TC-04`（LDAP 失陷/未绑定私钥拦截）、`TC-05`（Golden SAML 伪造/未上链账号拦截）、`TC-06`（链上吊销即时阻断）以及 ACS 处 XML 签名篡改检测。
- **性能基准测试 (`tests/benchmark.py`)**：执行 `N=200` 单次认证分阶段微基准与 `10` ~ `200` 并发压测。

**Linux：**

```bash
PYTHONPATH=. .venv/bin/pytest -v tests/test_security_e2e.py
PYTHONPATH=. .venv/bin/python tests/benchmark.py
```

**Windows (PowerShell)：**

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\pytest.exe -v tests\test_security_e2e.py
.\.venv\Scripts\python.exe tests\benchmark.py
```
