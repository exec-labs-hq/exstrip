"""Structured result types for the ExStrip SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import NamedTuple


class Span(NamedTuple):
    """A detected PII or secret span using Unicode character offsets."""

    start: int
    end: int
    label: str


@dataclass(frozen=True, slots=True)
class Assignment:
    """Identity resolution and replacement decision for a single detected span."""

    start: int
    end: int
    label: str
    entity_id: int
    score: float
    ambiguous: bool
    linked: bool
    replacement: str

    @property
    def entity(self) -> int:
        """Alias for `entity_id`."""
        return self.entity_id


@dataclass(frozen=True, slots=True)
class StripStats:
    """Summary counts for a single `strip()` call."""

    spans_detected: int
    entities_assigned: int
    linked_mentions: int
    ambiguous_mentions: int


@dataclass(frozen=True, slots=True)
class StripResult:
    """Structured output returned by `ex.strip(text)` and `session.strip(text)`."""

    text: str
    assignments: list[Assignment] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    stats: StripStats = field(default_factory=lambda: StripStats(0, 0, 0, 0))
