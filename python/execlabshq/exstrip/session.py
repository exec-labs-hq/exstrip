"""Stateful identity session with optional encrypted restoration."""

from __future__ import annotations

import secrets
from typing import TYPE_CHECKING

from . import _native
from .result import Assignment, StripResult, StripStats

if TYPE_CHECKING:
    from .storage import EncryptedSqliteStore


class Session:
    """Maintains bounded identity context across related messages or documents.

    When `restore=False` (the default), the session retains only bounded
    identity context for linking subsequent mentions and never stores a
    reversible original-to-replacement mapping table.
    """

    def __init__(
        self,
        *,
        session_id: str | None = None,
        locale: str = "en_US",
        bias: float = _native.RECALL_BIAS,
        restore: bool = False,
        store: EncryptedSqliteStore | None = None,
        pack: _native.Pack | None = None,
        pack_source: str | None = None,
        seed: int | None = None,
    ) -> None:
        self.id: str = session_id if session_id is not None else secrets.token_hex(16)
        self.locale: str = locale
        self.restore_enabled: bool = restore
        self._bias: float = bias
        self._store: EncryptedSqliteStore | None = store if restore else None
        self._memory_mappings: list[tuple[str, str]] = []
        self._closed: bool = False
        self._native_session = _native.V3Session(
            secrets.randbits(64) if seed is None else seed,
            locale,
            restore,
            pack if pack is not None else pack_source,
        )

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("Session is closed.")

    def strip(self, text: str) -> StripResult:
        """Detect PII, resolve identities, and apply locale-aware replacements."""
        self._ensure_open()
        safe_text, rows, warnings, stats_tuple, new_mappings = self._native_session.strip(
            text, self._bias
        )
        assignments = [Assignment(*row) for row in rows]
        stats = StripStats(*stats_tuple)

        if self.restore_enabled and new_mappings:
            if self._store is not None:
                self._store.save_mappings(self.id, new_mappings)
            else:
                self._memory_mappings.extend(new_mappings)

        return StripResult(
            text=safe_text,
            assignments=assignments,
            warnings=list(warnings),
            stats=stats,
        )

    def restore(self, text: str) -> str:
        """Restore original values in `text` using retained session mappings."""
        self._ensure_open()
        if not self.restore_enabled:
            raise RuntimeError(
                "Restoration is disabled for this session. "
                "Create the client with exstrip(..., restore=True) to enable restoration."
            )
        if self._store is not None:
            pairs = self._store.load_mappings(self.id)
        else:
            pairs = self._memory_mappings
        if not pairs:
            return text
        return _native.restore(text, pairs)

    def close(self) -> None:
        """Release active session resources. Retained SQLite mappings (if any) remain persisted."""
        if not self._closed:
            self._closed = True
            self._native_session.close()
            self._memory_mappings.clear()

    def delete(self) -> None:
        """Delete all retained mappings for this session and release active resources."""
        if self._store is not None:
            self._store.delete_session(self.id)
        self._memory_mappings.clear()
        self.close()

    def __enter__(self) -> Session:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
