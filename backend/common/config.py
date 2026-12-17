import json
import os
from pathlib import Path
from typing import Any, Dict

BASE_DIR = Path(__file__).resolve().parents[2]
RUNTIME_DIR = Path(os.environ.get("RUNTIME_DIR", str(BASE_DIR / "runtime")))
KEYS_DIR = RUNTIME_DIR / "keys"
DEPLOYMENT_PATH = Path(os.environ.get("DEPLOYMENT_PATH", str(RUNTIME_DIR / "deployment.json")))
LDAP_DB_PATH = Path(os.environ.get("LDAP_DB_PATH", str(RUNTIME_DIR / "ldap_directory.db")))
BENCHMARK_OUT_PATH = Path(
    os.environ.get("BENCHMARK_OUT_PATH", str(RUNTIME_DIR / "benchmark_results.json"))
)

IDP_PRIV_KEY_PATH = Path(os.environ.get("IDP_PRIV_KEY_PATH", str(KEYS_DIR / "idp_private.pem")))
IDP_PUB_KEY_PATH = Path(os.environ.get("IDP_PUB_KEY_PATH", str(KEYS_DIR / "idp_public.pem")))

IDP_URL = os.environ.get("IDP_URL", "http://127.0.0.1:8001")
SP_URL = os.environ.get("SP_URL", "http://127.0.0.1:8000")
IDP_ENTITY_ID = os.environ.get("IDP_ENTITY_ID", "https://idp.xauat.edu.cn/saml/metadata")
SP_ENTITY_ID = os.environ.get("SP_ENTITY_ID", "https://sp.xauat.edu.cn/saml/metadata")
BLOCKCHAIN_RPC_URL = os.environ.get("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545")
DEFAULT_ORG_SALT = os.environ.get("ORG_SALT", "XAUAT-SAML-LDAP-BC-2026-SALT-9F3A7C1D")
NONCE_TTL_SECONDS = int(os.environ.get("NONCE_TTL_SECONDS", "120"))
ALLOW_TEST_TTL_OVERRIDE = os.environ.get("ALLOW_TEST_TTL_OVERRIDE", "1") == "1"
SESSION_HMAC_SECRET = os.environ.get(
    "SESSION_HMAC_SECRET", "xauat-sp-gateway-session-secret-2026-dev"
)

# Deterministic local Hardhat dev accounts (mnemonic: "test test test ... junk").
# Used strictly for local prototype simulation and automated E2E tests.
HARDHAT_DEMO_ACCOUNTS = [
    {
        "label": "Admin Deployer (#0)",
        "uid": "admin",
        "address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "privateKey": (
            "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
        ),
        "role": "contract_admin",
    },
    {
        "label": "Alice (#1 - 学生绑定钱包)",
        "uid": "alice",
        "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "privateKey": (
            "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
        ),
        "role": "user",
    },
    {
        "label": "Bob (#2 - 教师绑定钱包)",
        "uid": "bob",
        "address": "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "privateKey": (
            "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
        ),
        "role": "user",
    },
    {
        "label": "Attacker (#3 - 未绑定攻击者钱包)",
        "uid": "attacker",
        "address": "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
        "privateKey": (
            "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"
        ),
        "role": "attacker",
    },
    {
        "label": "Dave (#4 - 吊销测试账号钱包)",
        "uid": "dave",
        "address": "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
        "privateKey": (
            "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"
        ),
        "role": "user",
    },
]

DEMO_WALLET_BY_UID: Dict[str, Dict[str, str]] = {
    item["uid"]: item for item in HARDHAT_DEMO_ACCOUNTS
}


def ensure_runtime_dirs() -> None:
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    KEYS_DIR.mkdir(parents=True, exist_ok=True)


def load_deployment() -> Dict[str, Any]:
    if not DEPLOYMENT_PATH.exists():
        return {}
    with DEPLOYMENT_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def get_org_salt() -> str:
    dep = load_deployment()
    return dep.get("saltOrg") or DEFAULT_ORG_SALT
