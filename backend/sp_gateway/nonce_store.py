import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple

from backend.common.config import ALLOW_TEST_TTL_OVERRIDE, NONCE_TTL_SECONDS
from backend.common.crypto_utils import (
    compute_message_hash,
    format_siwe_message,
    keccak256_hex,
)


@dataclass
class ChallengeRecord:
    nonce: str
    nonce_hash: str
    id_hash: str
    uid: str
    dn: str
    cn: str
    mail: str
    role: str
    department: str
    wallet_hint: str
    siwe_message: str
    message_hash: str
    issued_at: str
    expiration_time: str
    expires_at: int
    consumed: bool = False


class NonceStore:
    """Thread-safe 128-bit challenge nonce cache with expiry & anti-replay tracking."""

    def __init__(self):
        self._lock = threading.Lock()
        self._challenges: Dict[str, ChallengeRecord] = {}

    def create_challenge(
        self,
        *,
        domain: str,
        uri: str,
        chain_id: int,
        id_hash: str,
        uid: str,
        dn: str,
        cn: str,
        mail: str,
        role: str,
        department: str,
        wallet_hint: str,
        ttl_override: Optional[int] = None,
    ) -> ChallengeRecord:
        nonce = secrets.token_hex(16)  # 128-bit cryptographic random nonce
        nonce_hash = keccak256_hex(nonce.encode("utf-8"))
        ttl = NONCE_TTL_SECONDS
        if ttl_override is not None and ALLOW_TEST_TTL_OVERRIDE:
            ttl = int(ttl_override)

        now_ts = int(time.time())
        expires_at = now_ts + ttl
        issued_at = datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        expiration_time = datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

        siwe_message = format_siwe_message(
            domain=domain,
            address=wallet_hint or "0x0000000000000000000000000000000000000000",
            uri=uri,
            statement="Sign in with your non-custodial wallet to complete SAML/LDAP + Blockchain MFA.",
            chain_id=chain_id,
            nonce=nonce,
            issued_at=issued_at,
            expiration_time=expiration_time,
            id_hash=id_hash,
        )
        message_hash = compute_message_hash(siwe_message)

        rec = ChallengeRecord(
            nonce=nonce,
            nonce_hash=nonce_hash,
            id_hash=id_hash,
            uid=uid,
            dn=dn,
            cn=cn,
            mail=mail,
            role=role,
            department=department,
            wallet_hint=wallet_hint,
            siwe_message=siwe_message,
            message_hash=message_hash,
            issued_at=issued_at,
            expiration_time=expiration_time,
            expires_at=expires_at,
            consumed=False,
        )
        with self._lock:
            self._challenges[nonce] = rec
        return rec

    def validate_for_consume(self, nonce: str) -> Tuple[Optional[ChallengeRecord], Optional[str]]:
        with self._lock:
            rec = self._challenges.get(nonce)
            if rec is None:
                return None, "NONCE_NOT_FOUND"
            if rec.consumed:
                return rec, "NONCE_REPLAYED"
            if int(time.time()) > rec.expires_at:
                return rec, "NONCE_EXPIRED"
            return rec, None

    def mark_consumed(self, nonce: str) -> None:
        with self._lock:
            rec = self._challenges.get(nonce)
            if rec is not None:
                rec.consumed = True
