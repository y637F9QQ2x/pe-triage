"""Hex byte patterns with wildcards, in the notation of PEiD-style signature files.

A pattern is a list of space-separated tokens: two hex digits match one byte,
``??`` matches any byte, and a token with one ``?`` (``?0``, ``A?``) matches
one nibble.  :meth:`BytePattern.search` finds a pattern in a buffer through
its longest run of fixed bytes, so scanning megabytes stays fast.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from .errors import ParseError

__all__ = ["BytePattern", "MAX_PATTERN_TOKENS"]

#: Longest pattern accepted.
MAX_PATTERN_TOKENS = 512
_HEX = "0123456789abcdefABCDEF"


def _token(token: str) -> Tuple[int, int]:
    """``(value, mask)`` for one token; mask 0 is a full wildcard."""
    if token == "??":
        return 0, 0
    if len(token) != 2:
        raise ParseError(f"invalid byte pattern token {token!r}")
    high, low = token
    if high in _HEX and low in _HEX:
        return int(token, 16), 0xFF
    if high == "?" and low in _HEX:
        return int(low, 16), 0x0F
    if high in _HEX and low == "?":
        return int(high, 16) << 4, 0xF0
    raise ParseError(f"invalid byte pattern token {token!r}")


@dataclass(frozen=True)
class BytePattern:
    """A parsed pattern.

    ``values`` holds one entry per token: the byte value for a fixed byte and
    None for a full wildcard (nibble wildcards are None there too; ``masks``
    has the exact rule).  Patterns are immutable and hashable.
    """

    text: str
    values: Tuple[Optional[int], ...]
    masks: Tuple[int, ...] = ()
    bits: Tuple[int, ...] = ()

    @classmethod
    def parse(cls, text: str) -> "BytePattern":
        tokens = str(text).split()
        if not tokens:
            raise ParseError("empty byte pattern")
        if len(tokens) > MAX_PATTERN_TOKENS:
            raise ParseError(f"byte pattern longer than {MAX_PATTERN_TOKENS} bytes")
        pairs = [_token(token) for token in tokens]
        if all(mask == 0 for _, mask in pairs):
            raise ParseError("byte pattern has no fixed bits")
        values = tuple(value if mask == 0xFF else None for value, mask in pairs)
        return cls(text, values, tuple(mask for _, mask in pairs), tuple(value for value, _ in pairs))

    def __len__(self) -> int:
        return len(self.values)

    def _rule(self) -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
        if self.masks:
            return self.masks, self.bits
        return (tuple(0 if value is None else 0xFF for value in self.values),
                tuple(value or 0 for value in self.values))

    def matches(self, data: bytes, offset: int = 0) -> bool:
        """True when the pattern matches ``data`` at ``offset``."""
        if offset < 0 or offset + len(self.values) > len(data):
            return False
        masks, bits = self._rule()
        for index, mask in enumerate(masks):
            if mask and data[offset + index] & mask != bits[index]:
                return False
        return True

    def anchor(self) -> Tuple[int, bytes]:
        """``(offset, bytes)`` of the longest run of fully fixed bytes ("" when there is none)."""
        best_start, best_length, start = 0, 0, None
        for index, value in enumerate(self.values + (None,)):
            if value is not None:
                if start is None:
                    start = index
            elif start is not None:
                if index - start > best_length:
                    best_start, best_length = start, index - start
                start = None
        return best_start, bytes(value for value in self.values[best_start:best_start + best_length])  # type: ignore[misc]

    def search(self, data: bytes, start: int = 0, end: Optional[int] = None, limit: int = 4096) -> int:
        """Offset of the first match in ``data[start:end]`` (-1 when there is none).

        At most ``limit`` anchor hits are verified, which bounds the work for
        patterns whose fixed bytes are very common.
        """
        stop = len(data) if end is None else max(0, min(end, len(data)))
        start = max(0, start)
        shift, needle = self.anchor()
        length = len(self.values)
        if not needle:
            for offset in range(start, max(start, stop - length + 1)):
                if self.matches(data, offset):
                    return offset
                limit -= 1
                if limit <= 0:
                    break
            return -1
        position = data.find(needle, start + shift, stop)
        tries = 0
        while position >= 0 and tries < limit:
            tries += 1
            offset = position - shift
            if offset + length <= stop and self.matches(data, offset):
                return offset
            position = data.find(needle, position + 1, stop)
        return -1
