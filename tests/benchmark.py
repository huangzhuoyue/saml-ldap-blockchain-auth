import datetime as dt
import json
import os
import secrets
import sqlite3
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List

from eth_account import Account
from eth_account.messages import encode_defunct

from backend.common.config import (
    BENCHMARK_OUT_PATH,
    DEFAULT_ORG_SALT,
    HARDHAT_DEMO_ACCOUNTS,
    IDP_ENTITY_ID,
    IDP_PRIV_KEY_PATH,
    IDP_PUB_KEY_PATH,
    SP_ENTITY_ID,
    SP_URL,
    ensure_runtime_dirs,
)
from backend.common.crypto_utils import (
    compute_id_hash,
    compute_message_hash,
    ensure_idp_rsa_keypair,
    format_siwe_message,
    keccak256_hex,
    sign_message_hash_eip191,
    split_signature_vrs,
)
from backend.common.ldap_store import LDAPDirectoryStore
from backend.common.saml_engine import build_signed_saml_response, verify_saml_response


def _percentile(values: List[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def _stats(values: List[float], label: str, delta_note: str = "") -> Dict:
    return {
        "label": label,
        "mean_ms": round(statistics.mean(values), 3),
        "median_ms": round(statistics.median(values), 3),
        "p95_ms": round(_percentile(values, 95), 3),
        "stdev_ms": round(statistics.stdev(values), 3) if len(values) > 1 else 0.0,
        "delta_note": delta_note,
    }


def run_sandbox_benchmark(iterations: int = 200):
    ensure_runtime_dirs()
    priv_key, pub_key, _ = ensure_idp_rsa_keypair(IDP_PRIV_KEY_PATH, IDP_PUB_KEY_PATH)

    ldap = LDAPDirectoryStore(":memory:")
    audit_db = sqlite3.connect(":memory:", check_same_thread=False)
    audit_db.execute(
        "CREATE TABLE IF NOT EXISTS login_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, id_hash TEXT, nonce_hash TEXT, ts INTEGER)"
    )
    audit_db.commit()
    audit_lock = threading.Lock()

    alice_acct = HARDHAT_DEMO_ACCOUNTS[1]
    alice_user = ldap.get_user("alice")
    alice_id_hash = compute_id_hash(alice_user.dn, alice_user.uid, DEFAULT_ORG_SALT)
    contract_mirror = {alice_id_hash: {"wallet": alice_acct["address"], "active": True}}

    def single_iteration() -> Dict[str, float]:
        t0 = time.perf_counter()
        user = ldap.bind("alice", "Alice@2026!")
        assert user is not None
        t1 = time.perf_counter()

        saml_b64, _ = build_signed_saml_response(
            issuer_entity_id=IDP_ENTITY_ID,
            sp_entity_id=SP_ENTITY_ID,
            acs_url=f"{SP_URL}/saml/acs",
            dn=user.dn,
            uid=user.uid,
            cn=user.cn,
            mail=user.mail,
            role=user.role,
            department=user.department,
            private_key=priv_key,
        )
        t2 = time.perf_counter()

        assertion = verify_saml_response(saml_b64, pub_key, expected_audience=SP_ENTITY_ID)
        id_hash = compute_id_hash(assertion.dn, assertion.uid, DEFAULT_ORG_SALT)
        t3 = time.perf_counter()

        nonce = secrets.token_hex(16)
        siwe = format_siwe_message(
            domain="127.0.0.1:8000",
            address=alice_acct["address"],
            uri=f"{SP_URL}/auth/wallet/verify",
            statement="Benchmark login",
            chain_id=31337,
            nonce=nonce,
            issued_at="2026-11-25T11:00:00Z",
            expiration_time="2026-11-25T11:02:00Z",
            id_hash=id_hash,
        )
        msg_hash = compute_message_hash(siwe)
        sig = sign_message_hash_eip191(msg_hash, alice_acct["privateKey"])
        t4 = time.perf_counter()

        rec = contract_mirror.get(id_hash)
        assert rec and rec["active"]
        raw_hash = bytes.fromhex(msg_hash[2:])
        recovered = Account.recover_message(encode_defunct(primitive=raw_hash), signature=sig)
        assert recovered.lower() == rec["wallet"].lower()
        t5 = time.perf_counter()

        nonce_hash = keccak256_hex(nonce.encode("utf-8"))
        with audit_lock:
            audit_db.execute(
                "INSERT INTO login_audit (id_hash, nonce_hash, ts) VALUES (?, ?, ?)",
                (id_hash, nonce_hash, int(time.time())),
            )
            audit_db.commit()
        t6 = time.perf_counter()

        s1 = (t1 - t0) * 1000
        s2 = (t2 - t1) * 1000
        s3 = (t3 - t2) * 1000
        s4 = (t4 - t3) * 1000
        s5a = (t5 - t4) * 1000
        s5b = (t6 - t5) * 1000
        return {
            "s1": s1,
            "s2": s2,
            "s3": s3,
            "s4": s4,
            "s5a": s5a,
            "s5b": s5b,
            "baseline": s1 + s2 + s3,
            "enhanced_ro": s1 + s2 + s3 + s4 + s5a,
            "enhanced_audit": s1 + s2 + s3 + s4 + s5a + s5b,
        }

    # Warmup
    for _ in range(5):
        single_iteration()

    samples = [single_iteration() for _ in range(iterations)]
    b_mean = statistics.mean(x["baseline"] for x in samples)
    ro_mean = statistics.mean(x["enhanced_ro"] for x in samples)
    au_mean = statistics.mean(x["enhanced_audit"] for x in samples)

    stages = [
        _stats([x["s1"] for x in samples], "阶段 1：LDAP 目录认证 (PBKDF2)"),
        _stats([x["s2"] for x in samples], "阶段 2：SAML 断言签发 (RSA-2048)"),
        _stats([x["s3"] for x in samples], "阶段 3：SAML 验签解析"),
        _stats([x["s4"] for x in samples], "阶段 4：Nonce 构造与钱包 ECDSA 签名"),
        _stats([x["s5a"] for x in samples], "阶段 5a：合约只读校验 (eth_call 镜像)"),
        _stats([x["s5b"] for x in samples], "阶段 5b：同步落盘审计写回"),
        _stats([x["baseline"] for x in samples], "总计：传统 SAML/LDAP 基线方案", "基准 (0%)"),
        _stats(
            [x["enhanced_ro"] for x in samples],
            "总计：区块链增强 (只读验证模式)",
            f"+{ro_mean - b_mean:.3f} (+{((ro_mean - b_mean) / b_mean) * 100:.1f}%)",
        ),
        _stats(
            [x["enhanced_audit"] for x in samples],
            "总计：区块链增强 (同步审计写回)",
            f"+{au_mean - b_mean:.3f} (+{((au_mean - b_mean) / b_mean) * 100:.1f}%)",
        ),
    ]

    def run_baseline_once():
        t0 = time.perf_counter()
        user = ldap.bind("alice", "Alice@2026!")
        saml_b64, _ = build_signed_saml_response(
            issuer_entity_id=IDP_ENTITY_ID,
            sp_entity_id=SP_ENTITY_ID,
            acs_url=f"{SP_URL}/saml/acs",
            dn=user.dn,
            uid=user.uid,
            cn=user.cn,
            mail=user.mail,
            role=user.role,
            department=user.department,
            private_key=priv_key,
        )
        verify_saml_response(saml_b64, pub_key, expected_audience=SP_ENTITY_ID)
        return (time.perf_counter() - t0) * 1000

    def run_enhanced_once():
        t0 = time.perf_counter()
        user = ldap.bind("alice", "Alice@2026!")
        saml_b64, _ = build_signed_saml_response(
            issuer_entity_id=IDP_ENTITY_ID,
            sp_entity_id=SP_ENTITY_ID,
            acs_url=f"{SP_URL}/saml/acs",
            dn=user.dn,
            uid=user.uid,
            cn=user.cn,
            mail=user.mail,
            role=user.role,
            department=user.department,
            private_key=priv_key,
        )
        assertion = verify_saml_response(saml_b64, pub_key, expected_audience=SP_ENTITY_ID)
        id_hash = compute_id_hash(assertion.dn, assertion.uid, DEFAULT_ORG_SALT)
        nonce = secrets.token_hex(16)
        siwe = format_siwe_message(
            domain="127.0.0.1:8000",
            address=alice_acct["address"],
            uri=f"{SP_URL}/auth/wallet/verify",
            statement="Benchmark login",
            chain_id=31337,
            nonce=nonce,
            issued_at="2026-11-25T11:00:00Z",
            expiration_time="2026-11-25T11:02:00Z",
            id_hash=id_hash,
        )
        msg_hash = compute_message_hash(siwe)
        sig = sign_message_hash_eip191(msg_hash, alice_acct["privateKey"])
        rec = contract_mirror[id_hash]
        recovered = Account.recover_message(
            encode_defunct(primitive=bytes.fromhex(msg_hash[2:])), signature=sig
        )
        assert recovered.lower() == rec["wallet"].lower()
        return (time.perf_counter() - t0) * 1000

    conc_levels = [10, 20, 50, 100, 200]
    conc_results = []
    for n_req in conc_levels:
        workers = min(16, n_req)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            b_lat = list(pool.map(lambda _: run_baseline_once(), range(n_req)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            e_lat = list(pool.map(lambda _: run_enhanced_once(), range(n_req)))
        conc_results.append(
            {
                "concurrency": n_req,
                "baseline_mean_ms": round(statistics.mean(b_lat), 2),
                "baseline_p95_ms": round(_percentile(b_lat, 95), 2),
                "enhanced_mean_ms": round(statistics.mean(e_lat), 2),
                "enhanced_p95_ms": round(_percentile(e_lat, 95), 2),
            }
        )

    live_rpc = None
    try:
        from backend.sp_gateway.blockchain_client import BlockchainClient

        bc = BlockchainClient()
        if bc.reload() and bc.w3 and bc.w3.is_connected():
            msg_hash = compute_message_hash("LIVE-RPC-BENCH")
            sig = sign_message_hash_eip191(msg_hash, alice_acct["privateKey"])
            v, r, s = split_signature_vrs(sig)

            ro_times = []
            for _ in range(30):
                ts = time.perf_counter()
                ok, reason = bc.verify_login_signature(alice_id_hash, msg_hash, v, r, s)
                assert ok and reason == "OK"
                ro_times.append((time.perf_counter() - ts) * 1000)

            tx_times = []
            for idx in range(5):
                n_hash = keccak256_hex(f"bench-{time.time_ns()}-{idx}".encode("utf-8"))
                exp = int(time.time()) + 120
                ts = time.perf_counter()
                ok, reason, _ = bc.verify_and_audit_login(
                    alice_id_hash, n_hash, exp, msg_hash, v, r, s
                )
                assert ok and reason == "OK"
                tx_times.append((time.perf_counter() - ts) * 1000)

            live_rpc = {
                "samples": len(ro_times),
                "tx_samples": len(tx_times),
                "eth_call_mean_ms": round(statistics.mean(ro_times), 3),
                "audit_tx_mean_ms": round(statistics.mean(tx_times), 3),
            }
    except Exception as exc:
        live_rpc = {"error": str(exc)}

    result = {
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "iterations": iterations,
        "single_auth_stages": stages,
        "concurrency": conc_results,
        "live_evm_rpc": live_rpc,
    }
    BENCHMARK_OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with BENCHMARK_OUT_PATH.open("w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)
    return result


if __name__ == "__main__":
    n = int(os.environ.get("BENCHMARK_N", "200"))
    summary = run_sandbox_benchmark(iterations=n)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
