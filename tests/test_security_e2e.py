import base64
import os

import httpx
import pytest

from backend.common.config import HARDHAT_DEMO_ACCOUNTS
from backend.common.crypto_utils import sign_message_hash_eip191

SP_URL = os.environ.get("SP_URL", "http://127.0.0.1:8000")
IDP_URL = os.environ.get("IDP_URL", "http://127.0.0.1:8001")

ALICE_WALLET = HARDHAT_DEMO_ACCOUNTS[1]
ATTACKER_WALLET = HARDHAT_DEMO_ACCOUNTS[3]
DAVE_WALLET = HARDHAT_DEMO_ACCOUNTS[4]


def _idp_login(client: httpx.Client, uid: str, password: str) -> dict:
    resp = client.post(f"{IDP_URL}/idp/api/login", json={"uid": uid, "password": password})
    assert resp.status_code == 200, f"IdP login failed: {resp.text}"
    return resp.json()


def _sp_acs(client: httpx.Client, saml_response: str, ttl_override=None) -> dict:
    payload = {"saml_response": saml_response}
    if ttl_override is not None:
        payload["ttl_override"] = ttl_override
    resp = client.post(f"{SP_URL}/saml/acs", json=payload)
    assert resp.status_code == 200, f"SP ACS failed: {resp.text}"
    return resp.json()


def test_tc01_normal_enhanced_login():
    """TC-01: Valid LDAP + valid SAML + bound wallet signature -> OK."""
    with httpx.Client(timeout=15.0) as client:
        login = _idp_login(client, "alice", "Alice@2026!")
        acs = _sp_acs(client, login["saml_response"])
        sig = sign_message_hash_eip191(
            acs["challenge"]["message_hash"], ALICE_WALLET["privateKey"]
        )
        res = client.post(
            f"{SP_URL}/auth/wallet/verify",
            json={
                "wallet": ALICE_WALLET["address"],
                "nonce": acs["challenge"]["nonce"],
                "signature": sig,
            },
        )
        body = res.json()
        assert res.status_code == 200
        assert body["verified"] is True
        assert body["reason"] == "OK"
        assert body["session_token"]


def test_tc02_nonce_replay_attack():
    """TC-02: Re-submitting an already consumed nonce & valid signature -> NONCE_REPLAYED."""
    with httpx.Client(timeout=15.0) as client:
        login = _idp_login(client, "alice", "Alice@2026!")
        acs = _sp_acs(client, login["saml_response"])
        sig = sign_message_hash_eip191(
            acs["challenge"]["message_hash"], ALICE_WALLET["privateKey"]
        )
        payload = {
            "wallet": ALICE_WALLET["address"],
            "nonce": acs["challenge"]["nonce"],
            "signature": sig,
        }
        first = client.post(f"{SP_URL}/auth/wallet/verify", json=payload)
        assert first.status_code == 200

        replay = client.post(f"{SP_URL}/auth/wallet/verify", json=payload)
        assert replay.status_code == 401
        assert replay.json()["reason"] == "NONCE_REPLAYED"


def test_tc03_expired_challenge():
    """TC-03: Submitting challenge with TTL=-10s -> NONCE_EXPIRED."""
    with httpx.Client(timeout=15.0) as client:
        login = _idp_login(client, "alice", "Alice@2026!")
        acs = _sp_acs(client, login["saml_response"], ttl_override=-10)
        sig = sign_message_hash_eip191(
            acs["challenge"]["message_hash"], ALICE_WALLET["privateKey"]
        )
        res = client.post(
            f"{SP_URL}/auth/wallet/verify",
            json={
                "wallet": ALICE_WALLET["address"],
                "nonce": acs["challenge"]["nonce"],
                "signature": sig,
            },
        )
        assert res.status_code == 401
        assert res.json()["reason"] == "NONCE_EXPIRED"


def test_tc04_ldap_compromise_wrong_wallet():
    """TC-04: Attacker has valid LDAP password & SAML assertion, signs with unbound key -> INVALID_WALLET_SIGNATURE."""
    with httpx.Client(timeout=15.0) as client:
        login = _idp_login(client, "alice", "Alice@2026!")
        acs = _sp_acs(client, login["saml_response"])
        sig = sign_message_hash_eip191(
            acs["challenge"]["message_hash"], ATTACKER_WALLET["privateKey"]
        )
        res = client.post(
            f"{SP_URL}/auth/wallet/verify",
            json={
                "wallet": ATTACKER_WALLET["address"],
                "nonce": acs["challenge"]["nonce"],
                "signature": sig,
            },
        )
        assert res.status_code == 401
        assert res.json()["reason"] == "INVALID_WALLET_SIGNATURE"


def test_tc05_golden_saml_unanchored_tampering():
    """TC-05: Forged/tampered SAML assertion pointing to unanchored superadmin -> IDENTITY_NOT_ANCHORED."""
    with httpx.Client(timeout=15.0) as client:
        forged = client.post(
            f"{IDP_URL}/idp/api/demo/forge_tampered_saml",
            json={
                "uid": "superadmin",
                "dn": "uid=superadmin,ou=admin,dc=xauat,dc=edu,dc=cn",
            },
        )
        assert forged.status_code == 200
        acs = _sp_acs(client, forged.json()["saml_response"])
        sig = sign_message_hash_eip191(
            acs["challenge"]["message_hash"], ALICE_WALLET["privateKey"]
        )
        res = client.post(
            f"{SP_URL}/auth/wallet/verify",
            json={
                "wallet": ALICE_WALLET["address"],
                "nonce": acs["challenge"]["nonce"],
                "signature": sig,
            },
        )
        assert res.status_code == 401
        assert res.json()["reason"] == "IDENTITY_NOT_ANCHORED"


def test_tc06_onchain_revocation_blocks_login():
    """TC-06: Revoking identity on-chain immediately blocks subsequent valid logins -> IDENTITY_REVOKED."""
    with httpx.Client(timeout=20.0) as client:
        revoke_res = client.post(f"{SP_URL}/api/admin/revoke", json={"uid": "dave"})
        assert revoke_res.status_code == 200
        try:
            login = _idp_login(client, "dave", "Dave@2026!")
            acs = _sp_acs(client, login["saml_response"])
            sig = sign_message_hash_eip191(
                acs["challenge"]["message_hash"], DAVE_WALLET["privateKey"]
            )
            res = client.post(
                f"{SP_URL}/auth/wallet/verify",
                json={
                    "wallet": DAVE_WALLET["address"],
                    "nonce": acs["challenge"]["nonce"],
                    "signature": sig,
                },
            )
            assert res.status_code == 401
            assert res.json()["reason"] == "IDENTITY_REVOKED"
        finally:
            restore_res = client.post(
                f"{SP_URL}/api/admin/bind",
                json={"uid": "dave", "wallet": DAVE_WALLET["address"]},
            )
            assert restore_res.status_code == 200


def test_xml_signature_tampering_rejected_at_acs():
    """Extra check: Modifying SAML XML attributes without IdP re-signing -> SAML_SIGNATURE_INVALID."""
    with httpx.Client(timeout=15.0) as client:
        login = _idp_login(client, "alice", "Alice@2026!")
        tampered_xml = login["assertion_xml"].replace(
            "uid=alice,ou=students,dc=xauat,dc=edu,dc=cn",
            "uid=superadmin,ou=admin,dc=xauat,dc=edu,dc=cn",
        )
        tampered_b64 = base64.b64encode(tampered_xml.encode("utf-8")).decode("ascii")
        res = client.post(f"{SP_URL}/saml/acs", json={"saml_response": tampered_b64})
        assert res.status_code == 401
        assert res.json()["reason"] == "SAML_SIGNATURE_INVALID"
