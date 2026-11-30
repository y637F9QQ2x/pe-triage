"""The single exception type raised by the core parsers."""

from __future__ import annotations

__all__ = ["ParseError"]


class ParseError(ValueError):
    """Malformed, truncated or unsupported input.

    Every parser in :mod:`pe_triage.core` reports bad input with this
    exception (never ``IndexError``, ``struct.error``, ``RecursionError`` or
    ``MemoryError``), so callers need exactly one ``except`` clause.
    """
