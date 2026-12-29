"""ExecLabs ExStrip: local-first PII detection, identity-aware replacement, and optional restoration.

Primary API:
    from execlabshq import exstrip

    ex = exstrip("nano", locale="en_IN")
    result = ex.strip("Please contact Abdul Maajith. Abdul handles our invoices.")
    print(result.text)

Multi-message session:
    session = ex.session()
    first = session.strip("Please contact Abdul Maajith about the invoice.")
    second = session.strip("Abdul replied that the payment is complete.")

Optional encrypted restoration:
    ex = exstrip(
        "nano",
        locale="en_IN",
        restore=True,
        storage="./exstrip.sqlite3",
        key=my_32_byte_key,
    )
    session = ex.session("support-ticket-184")
    result = session.strip("Please contact Abdul Maajith.")
    restored = session.restore(llm_reply)
"""

from __future__ import annotations

import os
import secrets
import sys
import types
from collections.abc import Iterable, Mapping, Sequence

from . import _native
from .client import Exstrip, SUPPORTED_LOCALES, SUPPORTED_MODELS, _check_bias, _merge_learned_toml
from .result import Assignment, Span, StripResult, StripStats
from .session import Session
from .storage import EncryptedSqliteStore

__all__ = [
    "Assignment",
    "EncryptedSqliteStore",
    "Exstrip",
    "IdentitySession",
    "Pack",
    "Pairs",
    "RECALL_BIAS",
    "SUPPORTED_LOCALES",
    "SUPPORTED_MODELS",
    "Scrubber",
    "Session",
    "Span",
    "StripResult",
    "StripStats",
    "clean",
    "clean_batch",
    "detect",
    "learn",
    "protect",
    "protect_many",
    "restore",
]

#: Default neural recall bias (higher catches more PII; 5.0 is strict mode).
RECALL_BIAS: float = _native.RECALL_BIAS

#: `(stand-in, real_value)` pairs returned by legacy `protect` and accepted by `restore`.
Pairs = list[tuple[str, str]]

Pack = _native.Pack


def learn(name: str, examples: Iterable[str], *, near: str | None = None) -> str:
    """Return a self-tested TOML rule pack with synthetic examples (never stores real inputs)."""
    return _native.learn(name, list(examples), near)


def _check_batch(texts: Sequence[str]) -> None:
    if isinstance(texts, (str, bytes, Mapping)):
        raise TypeError("Pass a sequence of documents, or use clean() for a single string")


class IdentitySession:
    """Internal/legacy low-level identity scope. Prefer `ex = exstrip('nano'); ex.session()`."""

    def __init__(self, *, seed: int | None = None, bias: float = RECALL_BIAS):
        self._scope = _native.IdentityScope(secrets.randbits(64) if seed is None else seed)
        self._bias = _check_bias(bias)

    def protect(self, text: str) -> tuple[str, list[Assignment]]:
        safe, rows = self._scope.protect(text, self._bias)
        return safe, [Assignment(*row) for row in rows]

    def mappings(self) -> Pairs:
        return self._scope.mappings()

    def restore(self, text: str) -> str:
        return restore(text, self.mappings())


def detect(text: str, *, bias: float = RECALL_BIAS, pack: Pack | None = None) -> list[Span]:
    """Return detected PII/secret spans without mutating `text`."""
    return [Span(*span) for span in _native.detect(text, _check_bias(bias), pack)]


def clean(
    text: str,
    *,
    seed: int | None = None,
    bias: float = RECALL_BIAS,
    pack: Pack | None = None,
) -> str:
    """Stateless one-way scrub for a single document (returns only safe text, no restore map)."""
    return clean_batch([text], seed=seed, bias=bias, pack=pack)[0]


def clean_batch(
    texts: Sequence[str],
    *,
    seed: int | None = None,
    bias: float = RECALL_BIAS,
    pack: Pack | None = None,
) -> list[str]:
    """Scrub independent documents. Memory scales with batch size."""
    _check_batch(texts)
    if seed is None:
        seed = secrets.randbits(64)
    return _native.clean(list(texts), seed, _check_bias(bias), pack)


def protect(
    text: str,
    *,
    seed: int | None = None,
    bias: float = RECALL_BIAS,
    pack: Pack | None = None,
) -> tuple[str, Pairs]:
    """Legacy reversible scrub returning `(safe_text, pairs)`. Prefer `exstrip(..., restore=True)`."""
    [safe], pairs = protect_many([text], seed=seed, bias=bias, pack=pack)
    return safe, pairs


def protect_many(
    texts: list[str],
    *,
    seed: int | None = None,
    bias: float = RECALL_BIAS,
    pack: Pack | None = None,
) -> tuple[list[str], Pairs]:
    """Legacy correlated batch scrub returning `(safe_texts, pairs)`."""
    _check_batch(texts)
    if seed is None:
        seed = secrets.randbits(64)
    return _native.protect(texts, seed, _check_bias(bias), pack)


def restore(reply: str, pairs: Iterable[tuple[str, str]]) -> str:
    """Restore real values into an LLM reply produced from scrubbed text."""
    return _native.restore(reply, list(pairs))


class Scrubber:
    """Legacy reusable scrubber supporting inline custom ID learning and batch cleaning."""

    def __init__(
        self,
        *,
        bias: float = RECALL_BIAS,
        pack: Pack | str | None = None,
        learn_rules: Mapping[str, Sequence[str]] | None = None,
        seed: int | None = None,
    ) -> None:
        self.bias = _check_bias(bias)
        self.seed = seed
        if pack is not None and learn_rules:
            raise ValueError("Pass either `pack` or `learn_rules`, or combine TOML sources before constructing Pack.")
        if isinstance(pack, str):
            self.pack: Pack | None = Pack(pack)
        elif pack is not None:
            self.pack = pack
        elif learn_rules:
            blocks = [learn(name, examples) for name, examples in learn_rules.items()]
            merged = _merge_learned_toml(blocks)
            self.pack = Pack(merged)
        else:
            self.pack = None

    def clean(self, text: str, *, seed: int | None = None) -> str:
        return clean(text, seed=self.seed if seed is None else seed, bias=self.bias, pack=self.pack)

    def clean_batch(self, texts: Sequence[str], *, seed: int | None = None) -> list[str]:
        return clean_batch(texts, seed=self.seed if seed is None else seed, bias=self.bias, pack=self.pack)

    def detect(self, text: str) -> list[Span]:
        return detect(text, bias=self.bias, pack=self.pack)

    def protect(self, text: str, *, seed: int | None = None) -> tuple[str, Pairs]:
        return protect(text, seed=self.seed if seed is None else seed, bias=self.bias, pack=self.pack)

    def protect_many(self, texts: list[str], *, seed: int | None = None) -> tuple[list[str], Pairs]:
        return protect_many(texts, seed=self.seed if seed is None else seed, bias=self.bias, pack=self.pack)

    @staticmethod
    def restore(reply: str, pairs: Iterable[tuple[str, str]]) -> str:
        return restore(reply, pairs)


class _CallableExstripModule(types.ModuleType):
    """Allows `from execlabshq import exstrip; ex = exstrip('nano', locale='en_IN')`."""

    def __call__(
        self,
        model: str = "nano",
        *,
        locale: str = "en_US",
        restore: bool = False,
        storage: str | os.PathLike[str] | None = None,
        key: bytes | bytearray | str | None = None,
        bias: float = RECALL_BIAS,
        pack: Pack | str | None = None,
        learn_rules: Mapping[str, Sequence[str]] | None = None,
        seed: int | None = None,
    ) -> Exstrip:
        return Exstrip(
            model,
            locale=locale,
            restore=restore,
            storage=storage,
            key=key,
            bias=bias,
            pack=pack,
            learn_rules=learn_rules,
            seed=seed,
        )


sys.modules[__name__].__class__ = _CallableExstripModule
