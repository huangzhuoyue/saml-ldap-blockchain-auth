import base64
import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak


def keccak256_bytes(data: bytes) -> bytes:
    return bytes(keccak(data))


def keccak256_hex(data: bytes) -> str:
    return "0x" + keccak256_bytes(data).hex()


def compute_id_hash(dn: str, uid: str, salt_org: str) -> str:
    """Computes H_id = Keccak256(DN || '|' || UID || '|' || Salt_org) as 0x-prefixed 32-byte hex."""
    payload = f"{dn}|{uid}|{salt_org}".encode("utf-8")
    return keccak256_hex(payload)


def format_siwe_message(
    domain: str,
    address: str,
    uri: str,
    statement: str,
    chain_id: int,
    nonce: str,
    issued_at: str,
    expiration_time: str,
    id_hash: str,
) -> str:
    """Builds an EIP-4361 (Sign-In with Ethereum) structured challenge message."""
    return (
        f"{domain} wants you to sign in with your Ethereum account:\n"
        f"{address}\n\n"
        f"{statement}\n\n"
        f"URI: {uri}\n"
        f"Version: 1\n"
        f"Chain ID: {chain_id}\n"
        f"Nonce: {nonce}\n"
        f"Issued At: {issued_at}\n"
        f"Expiration Time: {expiration_time}\n"
        f"Resources:\n"
        f"- urn:xauat:identity-anchor:{id_hash}"
    )


def compute_message_hash(siwe_message: str) -> str:
    return keccak256_hex(siwe_message.encode("utf-8"))


def sign_message_hash_eip191(message_hash_hex: str, private_key: str) -> str:
    """Signs raw 32-byte messageHash using EIP-191 personal_sign semantics matching IdentityAnchorAuth.sol."""
    raw_hash = bytes.fromhex(message_hash_hex[2:] if message_hash_hex.startswith("0x") else message_hash_hex)
    if len(raw_hash) != 32:
        raise ValueError("message_hash_hex must represent exactly 32 bytes")
    signable = encode_defunct(primitive=raw_hash)
    signed = Account.sign_message(signable, private_key=private_key)
    return "0x" + signed.signature.hex()


def split_signature_vrs(signature_hex: str) -> Tuple[int, bytes, bytes]:
    clean = signature_hex[2:] if signature_hex.startswith("0x") else signature_hex
    sig_bytes = bytes.fromhex(clean)
    if len(sig_bytes) != 65:
        raise ValueError(f"Expected 65-byte ECDSA signature, got {len(sig_bytes)} bytes")
    r = sig_bytes[:32]
    s = sig_bytes[32:64]
    v = sig_bytes[64]
    if v < 27:
        v += 27
    return v, r, s


def ensure_idp_rsa_keypair(priv_path: Path, pub_path: Path):
    """Loads or creates a persistent RSA-2048 keypair for SAML 2.0 assertion signing."""
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)

    if priv_path.exists() and pub_path.exists():
        priv_pem = priv_path.read_bytes()
        pub_pem = pub_path.read_bytes()
        private_key = serialization.load_pem_private_key(priv_pem, password=None)
        public_key = serialization.load_pem_public_key(pub_pem)
        return private_key, public_key, pub_pem.decode("utf-8")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    try:
        priv_path.chmod(0o600)
    except OSError:
        pass

    return private_key, public_key, pub_pem.decode("utf-8")


def issue_session_token(payload: Dict[str, Any], secret: str, ttl_seconds: int = 1800) -> str:
    body = dict(payload)
    now = int(time.time())
    body.setdefault("iat", now)
    body.setdefault("exp", now + ttl_seconds)
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(secret.encode("utf-8"), b64_payload.encode("ascii"), hashlib.sha256).digest()
    b64_sig = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{b64_payload}.{b64_sig}"


def verify_session_token(token: str, secret: str) -> Dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 2:
        raise ValueError("Invalid token format")
    b64_payload, b64_sig = parts
    expected_sig = hmac.new(
        secret.encode("utf-8"), b64_payload.encode("ascii"), hashlib.sha256
    ).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
    if not hmac.compare_digest(b64_sig, expected_b64):
        raise ValueError("Invalid token signature")
    padded = b64_payload + "=" * (-len(b64_payload) % 4)
    data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    if int(data.get("exp", 0)) < int(time.time()):
        raise ValueError("Session token expired")
    return data
