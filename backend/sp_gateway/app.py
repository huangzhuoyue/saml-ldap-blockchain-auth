import json
import time
from pathlib import Path
from typing import Any, Dict, Optional

import httpx
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.common.config import (
    BENCHMARK_OUT_PATH,
    HARDHAT_DEMO_ACCOUNTS,
    IDP_PUB_KEY_PATH,
    IDP_URL,
    LDAP_DB_PATH,
    SESSION_HMAC_SECRET,
    SP_ENTITY_ID,
    SP_URL,
    ensure_runtime_dirs,
    get_org_salt,
)
from backend.common.crypto_utils import (
    compute_id_hash,
    issue_session_token,
    sign_message_hash_eip191,
    split_signature_vrs,
)
from backend.common.ldap_store import LDAPDirectoryStore
from backend.common.saml_engine import (
    SAMLVerificationError,
    build_authn_request,
    verify_saml_response,
)
from backend.sp_gateway.blockchain_client import BlockchainClient
from backend.sp_gateway.nonce_store import NonceStore

ensure_runtime_dirs()

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(title="Enhanced SP Authentication Gateway", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

blockchain = BlockchainClient()
nonce_store = NonceStore()
ldap_store = LDAPDirectoryStore(LDAP_DB_PATH)


def _load_idp_public_key():
    if IDP_PUB_KEY_PATH.exists():
        return serialization.load_pem_public_key(IDP_PUB_KEY_PATH.read_bytes())
    resp = httpx.get(f"{IDP_URL}/idp/metadata", timeout=5.0)
    resp.raise_for_status()
    pem = resp.json()["public_key_pem"].encode("utf-8")
    return serialization.load_pem_public_key(pem)


class SAMLACSRequest(BaseModel):
    saml_response: str
    wallet_hint: Optional[str] = None
    ttl_override: Optional[int] = None


class WalletVerifyRequest(BaseModel):
    wallet: str
    nonce: str
    signature: str
    audit_on_chain: bool = False


class AdminBindRequest(BaseModel):
    uid: str
    wallet: str


class AdminRevokeRequest(BaseModel):
    uid: str


@app.get("/")
def serve_index():
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/health")
def health():
    chain_ok = False
    chain_info: Dict[str, Any] = {}
    try:
        chain_info = blockchain.get_status()
        chain_ok = bool(chain_info.get("connected"))
    except Exception as exc:
        chain_info = {"connected": False, "error": str(exc)}
    return {
        "status": "ok",
        "service": "sp-auth-gateway",
        "entity_id": SP_ENTITY_ID,
        "blockchain": chain_info,
        "chain_ready": chain_ok,
    }


@app.get("/saml/login")
def saml_login(format: Optional[str] = None):
    req_id, saml_req_b64 = build_authn_request(
        sp_entity_id=SP_ENTITY_ID,
        acs_url=f"{SP_URL}/saml/acs",
        idp_sso_url=f"{IDP_URL}/idp/sso",
    )
    redirect_url = f"{IDP_URL}/idp/sso?SAMLRequest={saml_req_b64}"
    if format == "json":
        return {
            "request_id": req_id,
            "sp_entity_id": SP_ENTITY_ID,
            "acs_url": f"{SP_URL}/saml/acs",
            "idp_sso_url": f"{IDP_URL}/idp/sso",
            "saml_request": saml_req_b64,
            "redirect_url": redirect_url,
        }
    return RedirectResponse(url=redirect_url, status_code=302)


@app.post("/saml/acs")
async def saml_acs(request: Request):
    """Step 3 & Step 4: Verify SAMLResponse XMLDSig, compute H_id, issue 128-bit Nonce & EIP-4361 challenge."""
    content_type = request.headers.get("content-type", "")
    ttl_override = None
    wallet_hint = ""
    if "application/json" in content_type:
        body = await request.json()
        saml_b64 = body.get("saml_response", "")
        wallet_hint = body.get("wallet_hint") or ""
        ttl_override = body.get("ttl_override")
    else:
        form = await request.form()
        saml_b64 = str(form.get("SAMLResponse") or form.get("saml_response") or "")
        wallet_hint = str(form.get("wallet_hint") or "")

    if not saml_b64:
        return JSONResponse(
            {"ok": False, "reason": "SAML_MISSING", "detail": "SAMLResponse is required"},
            status_code=400,
        )

    t0 = time.perf_counter()
    try:
        pub_key = _load_idp_public_key()
        assertion = verify_saml_response(saml_b64, pub_key, expected_audience=SP_ENTITY_ID)
    except SAMLVerificationError as exc:
        return JSONResponse(
            {"ok": False, "reason": exc.code, "detail": exc.message},
            status_code=401,
        )
    t1 = time.perf_counter()

    salt_org = get_org_salt()
    id_hash = compute_id_hash(assertion.dn, assertion.uid, salt_org)

    # Optionally surface bound wallet hint (only non-PII address) if not provided.
    chain_record = {"anchored": False, "wallet": "", "active": False, "updated_at": 0}
    try:
        chain_record = blockchain.get_identity(id_hash)
    except Exception:
        pass

    effective_hint = wallet_hint or (
        chain_record["wallet"] if chain_record.get("anchored") else ""
    )
    challenge = nonce_store.create_challenge(
        domain=request.url.netloc or "127.0.0.1:8000",
        uri=f"{SP_URL}/auth/wallet/verify",
        chain_id=blockchain.chain_id,
        id_hash=id_hash,
        uid=assertion.uid,
        dn=assertion.dn,
        cn=assertion.cn,
        mail=assertion.mail,
        role=assertion.role,
        department=assertion.department,
        wallet_hint=effective_hint,
        ttl_override=ttl_override,
    )
    t2 = time.perf_counter()

    return JSONResponse(
        {
            "ok": True,
            "assertion": {
                "assertion_id": assertion.assertion_id,
                "issuer": assertion.issuer,
                "uid": assertion.uid,
                "dn": assertion.dn,
                "cn": assertion.cn,
                "mail": assertion.mail,
                "role": assertion.role,
                "department": assertion.department,
                "not_on_or_after": assertion.not_on_or_after,
            },
            "id_hash": id_hash,
            "chain_record": chain_record,
            "challenge": {
                "nonce": challenge.nonce,
                "nonce_hash": challenge.nonce_hash,
                "siwe_message": challenge.siwe_message,
                "message_hash": challenge.message_hash,
                "issued_at": challenge.issued_at,
                "expiration_time": challenge.expiration_time,
                "expires_at": challenge.expires_at,
            },
            "timings_ms": {
                "saml_verify_ms": round((t1 - t0) * 1000, 3),
                "challenge_build_ms": round((t2 - t1) * 1000, 3),
            },
        }
    )


@app.post("/auth/wallet/verify")
def wallet_verify(payload: WalletVerifyRequest):
    """Step 6 & Step 7: Check Nonce anti-replay/TTL, verify EIP-191 signature on-chain, issue session."""
    t0 = time.perf_counter()
    rec, err = nonce_store.validate_for_consume(payload.nonce)
    if err or rec is None:
        return JSONResponse(
            {
                "verified": False,
                "reason": err or "NONCE_NOT_FOUND",
                "detail": "Challenge nonce rejected by anti-replay/TTL guard",
            },
            status_code=401,
        )

    try:
        v, r, s = split_signature_vrs(payload.signature)
    except ValueError as exc:
        return JSONResponse(
            {"verified": False, "reason": "INVALID_WALLET_SIGNATURE", "detail": str(exc)},
            status_code=400,
        )

    t1 = time.perf_counter()
    audit_tx = None
    if payload.audit_on_chain:
        valid, reason, audit_tx = blockchain.verify_and_audit_login(
            rec.id_hash,
            rec.nonce_hash,
            rec.expires_at,
            rec.message_hash,
            v,
            r,
            s,
        )
    else:
        valid, reason = blockchain.verify_login_signature(
            rec.id_hash,
            rec.message_hash,
            v,
            r,
            s,
        )
    t2 = time.perf_counter()

    if not valid:
        return JSONResponse(
            {
                "verified": False,
                "reason": reason,
                "id_hash": rec.id_hash,
                "wallet": payload.wallet,
                "timings_ms": {
                    "nonce_check_ms": round((t1 - t0) * 1000, 3),
                    "chain_verify_ms": round((t2 - t1) * 1000, 3),
                },
            },
            status_code=401,
        )

    # Also require submitted wallet address to match the on-chain bound wallet.
    on_chain = blockchain.get_identity(rec.id_hash)
    if on_chain["wallet"].lower() != payload.wallet.strip().lower():
        return JSONResponse(
            {
                "verified": False,
                "reason": "INVALID_WALLET_SIGNATURE",
                "detail": "Submitted wallet does not match anchored wallet",
            },
            status_code=401,
        )

    nonce_store.mark_consumed(rec.nonce)
    session_token = issue_session_token(
        {
            "uid": rec.uid,
            "dn": rec.dn,
            "role": rec.role,
            "id_hash": rec.id_hash,
            "wallet": on_chain["wallet"],
        },
        SESSION_HMAC_SECRET,
    )
    t3 = time.perf_counter()

    return {
        "verified": True,
        "reason": "OK",
        "mode": "audit_tx" if payload.audit_on_chain else "eth_call_readonly",
        "session_token": session_token,
        "id_hash": rec.id_hash,
        "wallet": on_chain["wallet"],
        "user": {
            "uid": rec.uid,
            "dn": rec.dn,
            "cn": rec.cn,
            "mail": rec.mail,
            "role": rec.role,
            "department": rec.department,
        },
        "audit_tx": audit_tx,
        "timings_ms": {
            "nonce_check_ms": round((t1 - t0) * 1000, 3),
            "chain_verify_ms": round((t2 - t1) * 1000, 3),
            "session_issue_ms": round((t3 - t2) * 1000, 3),
        },
    }


@app.get("/api/chain/status")
def api_chain_status():
    try:
        return {"ok": True, **blockchain.get_status()}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.get("/api/demo/wallets")
def api_demo_wallets():
    return {
        "warning": "Local Hardhat deterministic development accounts only. Never use on mainnet.",
        "accounts": HARDHAT_DEMO_ACCOUNTS,
    }


@app.get("/api/admin/identities")
def api_admin_identities():
    salt_org = get_org_salt()
    users = ldap_store.list_users()
    rows = []
    for u in users:
        id_hash = compute_id_hash(u.dn, u.uid, salt_org)
        chain_rec = blockchain.get_identity(id_hash)
        rows.append(
            {
                "off_chain_ldap": u.to_dict(),
                "on_chain_commitment": {
                    "id_hash": id_hash,
                    "anchored": chain_rec["anchored"],
                    "wallet": chain_rec["wallet"],
                    "active": chain_rec["active"],
                    "updated_at": chain_rec["updated_at"],
                },
            }
        )
    return {"salt_org_masked": salt_org[:8] + "..." + salt_org[-4:], "identities": rows}


@app.post("/api/admin/bind")
def api_admin_bind(payload: AdminBindRequest):
    user = ldap_store.get_user(payload.uid)
    if user is None:
        raise HTTPException(status_code=404, detail=f"LDAP user '{payload.uid}' not found")
    id_hash = compute_id_hash(user.dn, user.uid, get_org_salt())
    tx = blockchain.bind_identity(id_hash, payload.wallet)
    return {"ok": True, "uid": user.uid, "id_hash": id_hash, "wallet": payload.wallet, "tx": tx}


@app.post("/api/admin/revoke")
def api_admin_revoke(payload: AdminRevokeRequest):
    user = ldap_store.get_user(payload.uid)
    if user is None:
        raise HTTPException(status_code=404, detail=f"LDAP user '{payload.uid}' not found")
    id_hash = compute_id_hash(user.dn, user.uid, get_org_salt())
    tx = blockchain.revoke_identity(id_hash)
    return {"ok": True, "uid": user.uid, "id_hash": id_hash, "tx": tx}


@app.get("/api/admin/events")
def api_admin_events(limit: int = 50):
    return {"events": blockchain.get_events(limit=limit)}


@app.get("/api/benchmarks/latest")
def api_benchmarks_latest():
    if not BENCHMARK_OUT_PATH.exists():
        return {"available": False, "message": "Benchmark has not been run yet."}
    with BENCHMARK_OUT_PATH.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return {"available": True, "data": data}


def _run_attack_scenario(case_id: str) -> Dict[str, Any]:
    """Executes live end-to-end TC-01..TC-06 against running IdP + SP + Hardhat node."""
    case_id = case_id.upper()
    with httpx.Client(timeout=15.0) as client:
        if case_id == "TC-01":
            login = client.post(
                f"{IDP_URL}/idp/api/login",
                json={"uid": "alice", "password": "Alice@2026!"},
            ).json()
            acs = client.post(
                f"{SP_URL}/saml/acs",
                json={"saml_response": login["saml_response"]},
            ).json()
            sig = sign_message_hash_eip191(
                acs["challenge"]["message_hash"],
                HARDHAT_DEMO_ACCOUNTS[1]["privateKey"],
            )
            res = client.post(
                f"{SP_URL}/auth/wallet/verify",
                json={
                    "wallet": HARDHAT_DEMO_ACCOUNTS[1]["address"],
                    "nonce": acs["challenge"]["nonce"],
                    "signature": sig,
                },
            )
            body = res.json()
            return {
                "case_id": "TC-01",
                "title": "正常双向增强登录",
                "expected": "OK",
                "actual": body.get("reason"),
                "passed": res.status_code == 200 and body.get("reason") == "OK",
                "detail": body,
            }

        if case_id == "TC-02":
            login = client.post(
                f"{IDP_URL}/idp/api/login",
                json={"uid": "alice", "password": "Alice@2026!"},
            ).json()
            acs = client.post(
                f"{SP_URL}/saml/acs",
                json={"saml_response": login["saml_response"]},
            ).json()
            sig = sign_message_hash_eip191(
                acs["challenge"]["message_hash"],
                HARDHAT_DEMO_ACCOUNTS[1]["privateKey"],
            )
            req_body = {
                "wallet": HARDHAT_DEMO_ACCOUNTS[1]["address"],
                "nonce": acs["challenge"]["nonce"],
                "signature": sig,
            }
            first = client.post(f"{SP_URL}/auth/wallet/verify", json=req_body)
            replay = client.post(f"{SP_URL}/auth/wallet/verify", json=req_body)
            body = replay.json()
            return {
                "case_id": "TC-02",
                "title": "挑战重放攻击测试",
                "expected": "NONCE_REPLAYED",
                "actual": body.get("reason"),
                "passed": first.status_code == 200
                and replay.status_code == 401
                and body.get("reason") == "NONCE_REPLAYED",
                "detail": body,
            }

        if case_id == "TC-03":
            login = client.post(
                f"{IDP_URL}/idp/api/login",
                json={"uid": "alice", "password": "Alice@2026!"},
            ).json()
            acs = client.post(
                f"{SP_URL}/saml/acs",
                json={"saml_response": login["saml_response"], "ttl_override": -10},
            ).json()
            sig = sign_message_hash_eip191(
                acs["challenge"]["message_hash"],
                HARDHAT_DEMO_ACCOUNTS[1]["privateKey"],
            )
            res = client.post(
                f"{SP_URL}/auth/wallet/verify",
                json={
                    "wallet": HARDHAT_DEMO_ACCOUNTS[1]["address"],
                    "nonce": acs["challenge"]["nonce"],
                    "signature": sig,
                },
            )
            body = res.json()
            return {
                "case_id": "TC-03",
                "title": "过期挑战时间戳测试 (TTL=-10s)",
                "expected": "NONCE_EXPIRED",
                "actual": body.get("reason"),
                "passed": res.status_code == 401 and body.get("reason") == "NONCE_EXPIRED",
                "detail": body,
            }

        if case_id == "TC-04":
            login = client.post(
                f"{IDP_URL}/idp/api/login",
                json={"uid": "alice", "password": "Alice@2026!"},
            ).json()
            acs = client.post(
                f"{SP_URL}/saml/acs",
                json={"saml_response": login["saml_response"]},
            ).json()
            # Attacker owns Alice's leaked password & SAML assertion, signs with attacker wallet #3.
            sig = sign_message_hash_eip191(
                acs["challenge"]["message_hash"],
                HARDHAT_DEMO_ACCOUNTS[3]["privateKey"],
            )
            res = client.post(
                f"{SP_URL}/auth/wallet/verify",
                json={
                    "wallet": HARDHAT_DEMO_ACCOUNTS[3]["address"],
                    "nonce": acs["challenge"]["nonce"],
                    "signature": sig,
                },
            )
            body = res.json()
            return {
                "case_id": "TC-04",
                "title": "LDAP 目录失陷模拟 (非绑定私钥伪造签名)",
                "expected": "INVALID_WALLET_SIGNATURE",
                "actual": body.get("reason"),
                "passed": res.status_code == 401
                and body.get("reason") == "INVALID_WALLET_SIGNATURE",
                "detail": body,
            }

        if case_id == "TC-05":
            forged = client.post(
                f"{IDP_URL}/idp/api/demo/forge_tampered_saml",
                json={
                    "uid": "superadmin",
                    "dn": "uid=superadmin,ou=admin,dc=xauat,dc=edu,dc=cn",
                },
            ).json()
            acs = client.post(
                f"{SP_URL}/saml/acs",
                json={"saml_response": forged["saml_response"]},
            ).json()
            sig = sign_message_hash_eip191(
                acs["challenge"]["message_hash"],
                HARDHAT_DEMO_ACCOUNTS[1]["privateKey"],
            )
            res = client.post(
                f"{SP_URL}/auth/wallet/verify",
                json={
                    "wallet": HARDHAT_DEMO_ACCOUNTS[1]["address"],
                    "nonce": acs["challenge"]["nonce"],
                    "signature": sig,
                },
            )
            body = res.json()
            return {
                "case_id": "TC-05",
                "title": "SAML 断言篡改 / Golden SAML 模拟",
                "expected": "IDENTITY_NOT_ANCHORED",
                "actual": body.get("reason"),
                "passed": res.status_code == 401
                and body.get("reason") == "IDENTITY_NOT_ANCHORED",
                "detail": body,
            }

        if case_id == "TC-06":
            dave_user = ldap_store.get_user("dave")
            dave_id_hash = compute_id_hash(dave_user.dn, dave_user.uid, get_org_salt())
            blockchain.revoke_identity(dave_id_hash)
            try:
                login = client.post(
                    f"{IDP_URL}/idp/api/login",
                    json={"uid": "dave", "password": "Dave@2026!"},
                ).json()
                acs = client.post(
                    f"{SP_URL}/saml/acs",
                    json={"saml_response": login["saml_response"]},
                ).json()
                sig = sign_message_hash_eip191(
                    acs["challenge"]["message_hash"],
                    HARDHAT_DEMO_ACCOUNTS[4]["privateKey"],
                )
                res = client.post(
                    f"{SP_URL}/auth/wallet/verify",
                    json={
                        "wallet": HARDHAT_DEMO_ACCOUNTS[4]["address"],
                        "nonce": acs["challenge"]["nonce"],
                        "signature": sig,
                    },
                )
                body = res.json()
                return {
                    "case_id": "TC-06",
                    "title": "链上身份吊销即时拦截测试",
                    "expected": "IDENTITY_REVOKED",
                    "actual": body.get("reason"),
                    "passed": res.status_code == 401
                    and body.get("reason") == "IDENTITY_REVOKED",
                    "detail": body,
                }
            finally:
                # Restore dave's active binding so demo state remains clean.
                blockchain.bind_identity(dave_id_hash, HARDHAT_DEMO_ACCOUNTS[4]["address"])

    raise HTTPException(status_code=404, detail=f"Unknown test case '{case_id}'")


@app.post("/api/demo/attack/{case_id}")
def api_demo_attack(case_id: str):
    if case_id.upper() == "ALL":
        results = [_run_attack_scenario(f"TC-0{i}") for i in range(1, 7)]
        return {
            "total": len(results),
            "passed": sum(1 for r in results if r["passed"]),
            "results": results,
        }
    return _run_attack_scenario(case_id)
