"""Primary ExStrip client."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence

from . import _native
from .result import Span, StripResult
from .session import Session
from .storage import EncryptedSqliteStore

SUPPORTED_MODELS: tuple[str, ...] = ("nano",)
SUPPORTED_LOCALES: tuple[str, ...] = tuple(_native.supported_locales())


def _check_bias(bias: float) -> float:
    if not 0 <= bias <= 20:
        raise ValueError("bias must be between 0 and 20")
    return float(bias)


def _merge_learned_toml(blocks: Sequence[str]) -> str:
    """Combine one or more TOML outputs from `learn()` into a single valid pack document."""
    if len(blocks) == 1:
        return blocks[0]
    header_lines: list[str] = []
    rule_sections: list[str] = []
    for idx, block in enumerate(blocks):
        lines = block.splitlines()
        split_at = next(
            (i for i, line in enumerate(lines) if line.strip().startswith("[[rule]]")),
            len(lines),
        )
        if idx == 0:
            header_lines = lines[:split_at]
        rule_sections.append("\n".join(lines[split_at:]))
    return "\n".join(header_lines).rstrip() + "\n\n" + "\n\n".join(rule_sections) + "\n"


class Exstrip:
    """Configured local-first ExStrip client.

    Usage:
        from execlabshq import exstrip

        ex = exstrip("nano", locale="en_IN")
        result = ex.strip("Please contact Abdul Maajith. Abdul handles our invoices.")
    """

    def __init__(
        self,
        model: str = "nano",
        *,
        locale: str = "en_US",
        restore: bool = False,
        storage: str | os.PathLike[str] | None = None,
        key: bytes | bytearray | str | None = None,
        bias: float = _native.RECALL_BIAS,
        pack: _native.Pack | str | None = None,
        learn_rules: Mapping[str, Sequence[str]] | None = None,
        seed: int | None = None,
    ) -> None:
        if model != "nano":
            raise ValueError(f"Unsupported model {model!r}; supported models: {', '.join(SUPPORTED_MODELS)}")

        self.model: str = model
        self.locale: str = locale
        self.restore_enabled: bool = bool(restore)
        self.bias: float = _check_bias(bias)
        self._seed: int | None = seed

        if pack is not None and learn_rules:
            raise ValueError("Pass either `pack` or `learn_rules`, not both.")
        if isinstance(pack, _native.Pack):
            self._pack: _native.Pack | None = pack
            self._pack_source: str | None = pack.source
        elif isinstance(pack, str):
            self._pack = _native.Pack(pack)
            self._pack_source = pack
        elif learn_rules:
            blocks = [_native.learn(name, list(examples), None) for name, examples in learn_rules.items()]
            merged = _merge_learned_toml(blocks)
            self._pack = _native.Pack(merged)
            self._pack_source = merged
        else:
            self._pack = None
            self._pack_source = None

        # Validate locale eagerly via a zero-cost native check.
        probe = _native.V3Session(0, locale, False, None)
        probe.close()

        self._store: EncryptedSqliteStore | None = None
        if self.restore_enabled and storage is not None:
            if key is None:
                raise ValueError(
                    "An encryption `key` is required when `restore=True` and persistent `storage` is configured."
                )
            self._store = EncryptedSqliteStore(storage, key)

    def strip(self, text: str) -> StripResult:
        """Detect, resolve identities, and replace PII in a single independent document.

        Does not persist any reversible restoration mappings.
        """
        with Session(
            locale=self.locale,
            bias=self.bias,
            restore=False,
            store=None,
            pack=self._pack,
            seed=self._seed,
        ) as ephemeral:
            return ephemeral.strip(text)

    def session(self, session_id: str | None = None) -> Session:
        """Create a stateful identity session for related messages or documents."""
        return Session(
            session_id=session_id,
            locale=self.locale,
            bias=self.bias,
            restore=self.restore_enabled,
            store=self._store,
            pack=self._pack,
            seed=self._seed,
        )

    def detect(self, text: str) -> list[Span]:
        """Return detected PII and secret spans without mutating `text`."""
        return [Span(*span) for span in _native.detect(text, self.bias, self._pack)]

    def close(self) -> None:
        """Close the backing encrypted SQLite store if one was opened."""
        if self._store is not None:
            self._store.close()

    def __enter__(self) -> Exstrip:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
