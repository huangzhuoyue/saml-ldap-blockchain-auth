import hashlib
import hmac
import os
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

PBKDF2_ITERATIONS = 10_000


@dataclass
class LDAPUser:
    dn: str
    uid: str
    cn: str
    mail: str
    role: str
    department: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "dn": self.dn,
            "uid": self.uid,
            "cn": self.cn,
            "mail": self.mail,
            "role": self.role,
            "department": self.department,
        }


DEFAULT_SEED_USERS = [
    (
        "uid=alice,ou=students,dc=xauat,dc=edu,dc=cn",
        "alice",
        "Alice Zhang (张爱丽)",
        "alice@xauat.edu.cn",
        "student",
        "信息与控制工程学院",
        "Alice@2026!",
    ),
    (
        "uid=bob,ou=faculty,dc=xauat,dc=edu,dc=cn",
        "bob",
        "Bob Li (李博)",
        "bob@xauat.edu.cn",
        "faculty",
        "计算机科学与技术系",
        "Bob@2026!",
    ),
    (
        "uid=dave,ou=students,dc=xauat,dc=edu,dc=cn",
        "dave",
        "Dave Wang (王大伟)",
        "dave@xauat.edu.cn",
        "student",
        "网络空间安全教研室",
        "Dave@2026!",
    ),
    (
        "uid=superadmin,ou=admin,dc=xauat,dc=edu,dc=cn",
        "superadmin",
        "Super Admin (未上链高权账号)",
        "superadmin@xauat.edu.cn",
        "superadmin",
        "信息化中心",
        "Admin@2026!",
    ),
]


class LDAPDirectoryStore:
    """SQLite-backed LDAPv3 directory simulation using PBKDF2-HMAC-SHA256 (10,000 rounds)."""

    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_defaults()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ldap_users (
                    uid TEXT PRIMARY KEY,
                    dn TEXT UNIQUE NOT NULL,
                    cn TEXT NOT NULL,
                    mail TEXT NOT NULL,
                    role TEXT NOT NULL,
                    department TEXT NOT NULL,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL
                )
                """
            )
            self._conn.commit()

    def _hash_password(self, password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )

    def _seed_defaults(self) -> None:
        with self._lock:
            cur = self._conn.execute("SELECT COUNT(*) AS cnt FROM ldap_users")
            if cur.fetchone()["cnt"] > 0:
                return
            for dn, uid, cn, mail, role, dept, pwd in DEFAULT_SEED_USERS:
                salt = os.urandom(16)
                pwd_hash = self._hash_password(pwd, salt)
                self._conn.execute(
                    """
                    INSERT INTO ldap_users (uid, dn, cn, mail, role, department, password_salt, password_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (uid, dn, cn, mail, role, dept, salt, pwd_hash),
                )
            self._conn.commit()

    def bind(self, uid: str, password: str) -> Optional[LDAPUser]:
        """Simulates LDAP Simple Bind: queries DN/entry and verifies PBKDF2 password hash."""
        with self._lock:
            row = self._conn.execute(
                "SELECT uid, dn, cn, mail, role, department, password_salt, password_hash FROM ldap_users WHERE uid = ?",
                (uid,),
            ).fetchone()
        if row is None:
            # Perform dummy PBKDF2 work to reduce user-enumeration timing side channel.
            self._hash_password(password, b"dummy-salt-00000")
            return None
        candidate = self._hash_password(password, bytes(row["password_salt"]))
        if not hmac.compare_digest(candidate, bytes(row["password_hash"])):
            return None
        return LDAPUser(
            dn=row["dn"],
            uid=row["uid"],
            cn=row["cn"],
            mail=row["mail"],
            role=row["role"],
            department=row["department"],
        )

    def get_user(self, uid: str) -> Optional[LDAPUser]:
        with self._lock:
            row = self._conn.execute(
                "SELECT uid, dn, cn, mail, role, department FROM ldap_users WHERE uid = ?",
                (uid,),
            ).fetchone()
        if row is None:
            return None
        return LDAPUser(
            dn=row["dn"],
            uid=row["uid"],
            cn=row["cn"],
            mail=row["mail"],
            role=row["role"],
            department=row["department"],
        )

    def list_users(self) -> List[LDAPUser]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT uid, dn, cn, mail, role, department FROM ldap_users ORDER BY uid"
            ).fetchall()
        return [
            LDAPUser(
                dn=r["dn"],
                uid=r["uid"],
                cn=r["cn"],
                mail=r["mail"],
                role=r["role"],
                department=r["department"],
            )
            for r in rows
        ]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
