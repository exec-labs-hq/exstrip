"""Encrypted SQLite mapping store for optional session restoration.

All original PII values are encrypted with RFC 8439 ChaCha20-Poly1305 AEAD
using a fresh 96-bit random nonce per row and associated data binding the
`(session_id, replacement)` pair so rows cannot be transplanted across sessions.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import threading
import time
from collections.abc import Sequence
from pathlib import Path

from . import _native

_SCHEMA = """
CREATE TABLE IF NOT EXISTS exstrip_mappings (
    session_id TEXT NOT NULL,
    replacement TEXT NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (session_id, replacement)
);
CREATE INDEX IF NOT EXISTS idx_exstrip_mappings_session
    ON exstrip_mappings (session_id);
"""


def _normalize_key(key: bytes | bytearray | str) -> bytes:
    """Normalize a user-supplied key into a 32-byte ChaCha20-Poly1305 key."""
    if isinstance(key, (bytes, bytearray)):
        if len(key) != 32:
            raise ValueError("Encryption key bytes must be exactly 32 bytes (256-bit).")
        return bytes(key)
    if isinstance(key, str):
        stripped = key.strip()
        if not stripped:
            raise ValueError("Encryption key must not be empty.")
        if len(stripped) == 64:
            try:
                return bytes.fromhex(stripped)
            except ValueError:
                pass
        return hashlib.sha256(b"exstrip:v3:sqlite-key:" + stripped.encode("utf-8")).digest()
    raise TypeError("Encryption key must be 32 bytes or a non-empty string.")


def _aad(session_id: str, replacement: str) -> bytes:
    return f"exstrip:v3:{session_id}\x00{replacement}".encode("utf-8")


class EncryptedSqliteStore:
    """Thread-safe, AEAD-encrypted SQLite storage for reversible session mappings."""

    def __init__(self, path: str | os.PathLike[str], key: bytes | bytearray | str) -> None:
        self._key = _normalize_key(key)
        self._path_str = os.fspath(path)
        self._lock = threading.RLock()
        self._closed = False

        if self._path_str != ":memory:":
            db_path = Path(self._path_str)
            if db_path.parent and not db_path.parent.exists():
                db_path.parent.mkdir(parents=True, exist_ok=True)
            # Pre-create with owner-only permissions (0600) on POSIX systems.
            if not db_path.exists() and os.name == "posix":
                fd = os.open(db_path, os.O_CREAT | os.O_RDWR, 0o600)
                os.close(fd)

        self._conn = sqlite3.connect(self._path_str, check_same_thread=False)
        try:
            if self._path_str != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()
        except Exception:
            self._conn.close()
            raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("EncryptedSqliteStore is closed.")

    def save_mappings(self, session_id: str, pairs: Sequence[tuple[str, str]]) -> None:
        """Encrypt and persist `(replacement, original)` pairs for `session_id`."""
        if not pairs:
            return
        now = time.time()
        rows: list[tuple[str, str, bytes, bytes, float]] = []
        for replacement, original in pairs:
            nonce = secrets.token_bytes(12)
            ciphertext = bytes(
                _native.aead_seal(
                    self._key,
                    nonce,
                    _aad(session_id, replacement),
                    original.encode("utf-8"),
                )
            )
            rows.append((session_id, replacement, nonce, ciphertext, now))

        with self._lock:
            self._ensure_open()
            self._conn.executemany(
                """
                INSERT INTO exstrip_mappings (session_id, replacement, nonce, ciphertext, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(session_id, replacement) DO NOTHING
                """,
                rows,
            )
            self._conn.commit()

    def load_mappings(self, session_id: str) -> list[tuple[str, str]]:
        """Decrypt and return all `(replacement, original)` pairs stored for `session_id`."""
        with self._lock:
            self._ensure_open()
            cur = self._conn.execute(
                "SELECT replacement, nonce, ciphertext FROM exstrip_mappings WHERE session_id = ? ORDER BY created_at ASC",
                (session_id,),
            )
            rows = cur.fetchall()

        pairs: list[tuple[str, str]] = []
        for replacement, nonce, ciphertext in rows:
            try:
                plain = bytes(
                    _native.aead_open(
                        self._key,
                        bytes(nonce),
                        _aad(session_id, replacement),
                        bytes(ciphertext),
                    )
                )
            except ValueError as exc:
                raise ValueError(
                    "Failed to decrypt restoration mapping (invalid key or tampered database)."
                ) from exc
            pairs.append((replacement, plain.decode("utf-8")))
        return pairs

    def delete_session(self, session_id: str) -> int:
        """Permanently delete all encrypted mappings for `session_id`."""
        with self._lock:
            self._ensure_open()
            cur = self._conn.execute(
                "DELETE FROM exstrip_mappings WHERE session_id = ?",
                (session_id,),
            )
            self._conn.commit()
            return cur.rowcount

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()
