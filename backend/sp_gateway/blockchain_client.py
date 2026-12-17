import threading
from typing import Any, Dict, List, Optional, Tuple

from eth_account import Account
from web3 import Web3
from web3.exceptions import ContractLogicError

from backend.common.config import BLOCKCHAIN_RPC_URL, DEMO_WALLET_BY_UID, load_deployment


def _to_bytes32(hex_str: str) -> bytes:
    clean = hex_str[2:] if hex_str.startswith("0x") else hex_str
    raw = bytes.fromhex(clean)
    if len(raw) != 32:
        raise ValueError(f"Expected 32 bytes, got {len(raw)}")
    return raw


class BlockchainClient:
    """Web3.py v7 adapter for IdentityAnchorAuth smart contract."""

    def __init__(self):
        self._lock = threading.Lock()
        self.w3: Optional[Web3] = None
        self.contract = None
        self.deployment: Dict[str, Any] = {}
        self.reload()

    def reload(self) -> bool:
        with self._lock:
            dep = load_deployment()
            if not dep or not dep.get("contractAddress") or not dep.get("abi"):
                self.deployment = {}
                self.contract = None
                return False
            rpc_url = dep.get("rpcUrl") or BLOCKCHAIN_RPC_URL
            self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
            self.contract = self.w3.eth.contract(
                address=Web3.to_checksum_address(dep["contractAddress"]),
                abi=dep["abi"],
            )
            self.deployment = dep
            return True

    def _ensure_ready(self) -> None:
        if self.contract is None or self.w3 is None:
            if not self.reload():
                raise RuntimeError("Smart contract deployment.json not found or not deployed")

    @property
    def chain_id(self) -> int:
        if self.deployment.get("chainId"):
            return int(self.deployment["chainId"])
        return 31337

    def get_status(self) -> Dict[str, Any]:
        self._ensure_ready()
        connected = self.w3.is_connected()
        block_num = self.w3.eth.block_number if connected else None
        return {
            "connected": connected,
            "rpc_url": self.deployment.get("rpcUrl") or BLOCKCHAIN_RPC_URL,
            "chain_id": self.chain_id,
            "block_number": block_num,
            "contract_name": self.deployment.get("contractName", "IdentityAnchorAuth"),
            "contract_address": self.deployment.get("contractAddress"),
            "admin_address": self.deployment.get("adminAddress"),
            "deployed_at": self.deployment.get("deployedAt"),
        }

    def get_identity(self, id_hash: str) -> Dict[str, Any]:
        self._ensure_ready()
        wallet, active, updated_at = self.contract.functions.getIdentity(
            _to_bytes32(id_hash)
        ).call()
        anchored = wallet != "0x0000000000000000000000000000000000000000"
        return {
            "id_hash": id_hash,
            "anchored": anchored,
            "wallet": wallet,
            "active": bool(active),
            "updated_at": int(updated_at),
        }

    def verify_login_signature(
        self, id_hash: str, message_hash: str, v: int, r: bytes, s: bytes
    ) -> Tuple[bool, str]:
        """Executes zero-Gas eth_call against IdentityAnchorAuth.verifyLoginSignature."""
        self._ensure_ready()
        valid, reason = self.contract.functions.verifyLoginSignature(
            _to_bytes32(id_hash),
            _to_bytes32(message_hash),
            int(v),
            r,
            s,
        ).call()
        return bool(valid), str(reason)

    def _send_signed_tx(self, fn_call, private_key: str) -> Dict[str, Any]:
        self._ensure_ready()
        acct = Account.from_key(private_key)
        with self._lock:
            nonce = self.w3.eth.get_transaction_count(acct.address, "pending")
            tx = fn_call.build_transaction(
                {
                    "from": acct.address,
                    "nonce": nonce,
                    "chainId": self.chain_id,
                    "gas": 300_000,
                    "gasPrice": self.w3.eth.gas_price,
                }
            )
            signed = acct.sign_transaction(tx)
            tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=15)
        return {
            "tx_hash": tx_hash.hex() if tx_hash.hex().startswith("0x") else "0x" + tx_hash.hex(),
            "block_number": int(receipt.blockNumber),
            "gas_used": int(receipt.gasUsed),
            "status": int(receipt.status),
        }

    def verify_and_audit_login(
        self,
        id_hash: str,
        nonce_hash: str,
        expires_at: int,
        message_hash: str,
        v: int,
        r: bytes,
        s: bytes,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """Executes on-chain transaction verifyAndAuditLogin (writes consumedNonces + LoginAudited)."""
        self._ensure_ready()
        admin_pk = DEMO_WALLET_BY_UID["admin"]["privateKey"]
        fn_call = self.contract.functions.verifyAndAuditLogin(
            _to_bytes32(id_hash),
            _to_bytes32(nonce_hash),
            int(expires_at),
            _to_bytes32(message_hash),
            int(v),
            r,
            s,
        )
        try:
            # Preflight eth_call so revert reasons surface cleanly without wasting tx.
            fn_call.call({"from": Account.from_key(admin_pk).address})
        except ContractLogicError as exc:
            reason = str(exc)
            for code in (
                "NONCE_EXPIRED",
                "NONCE_REPLAYED",
                "IDENTITY_INVALID",
                "INVALID_WALLET_SIGNATURE",
            ):
                if code in reason:
                    return False, code, None
            return False, "CONTRACT_REVERT", None

        tx_info = self._send_signed_tx(fn_call, admin_pk)
        return True, "OK", tx_info

    def bind_identity(self, id_hash: str, wallet: str) -> Dict[str, Any]:
        self._ensure_ready()
        admin_pk = DEMO_WALLET_BY_UID["admin"]["privateKey"]
        checksum_wallet = Web3.to_checksum_address(wallet)
        fn_call = self.contract.functions.bindIdentity(_to_bytes32(id_hash), checksum_wallet)
        return self._send_signed_tx(fn_call, admin_pk)

    def revoke_identity(
        self, id_hash: str, operator_private_key: Optional[str] = None
    ) -> Dict[str, Any]:
        self._ensure_ready()
        pk = operator_private_key or DEMO_WALLET_BY_UID["admin"]["privateKey"]
        fn_call = self.contract.functions.revokeIdentity(_to_bytes32(id_hash))
        return self._send_signed_tx(fn_call, pk)

    def get_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        self._ensure_ready()
        events: List[Dict[str, Any]] = []
        for event_name in ("IdentityBound", "IdentityRevoked", "LoginAudited"):
            ev = getattr(self.contract.events, event_name)
            logs = ev.get_logs(from_block=0)
            for log in logs:
                args = {
                    k: ("0x" + v.hex() if isinstance(v, (bytes, bytearray)) else v)
                    for k, v in dict(log["args"]).items()
                }
                tx_h = log["transactionHash"].hex()
                events.append(
                    {
                        "event": event_name,
                        "block_number": int(log["blockNumber"]),
                        "log_index": int(log["logIndex"]),
                        "tx_hash": tx_h if tx_h.startswith("0x") else "0x" + tx_h,
                        "args": args,
                    }
                )
        events.sort(key=lambda x: (x["block_number"], x["log_index"]), reverse=True)
        return events[:limit]
