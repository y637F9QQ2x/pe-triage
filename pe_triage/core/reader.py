"""Bounds-checked random-access reader over an immutable byte buffer.

Every accessor validates the requested range before touching the buffer, so a
malformed offset or length surfaces as :class:`~.errors.ParseError` and never
as ``IndexError`` or ``struct.error``.
"""

from __future__ import annotations

import struct
from typing import Tuple, Union

from .errors import ParseError

__all__ = ["Buffer", "ByteReader"]

Buffer = Union[bytes, bytearray, memoryview]

_U16_LE = struct.Struct("<H")
_U16_BE = struct.Struct(">H")
_U32_LE = struct.Struct("<I")
_U32_BE = struct.Struct(">I")
_U64_LE = struct.Struct("<Q")
_U64_BE = struct.Struct(">Q")


class ByteReader:
    """Read little/big-endian integers, byte ranges and C strings with explicit bounds checks."""

    __slots__ = ("_view", "_size")

    def __init__(self, data: Buffer) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("ByteReader expects bytes, bytearray or memoryview")
        view = memoryview(data)
        if not view.contiguous:
            view = memoryview(view.tobytes())
        if view.ndim != 1 or view.itemsize != 1 or view.format != "B":
            view = view.cast("B")
        self._view = view.toreadonly()
        self._size = len(self._view)

    def __len__(self) -> int:
        return self._size

    @property
    def view(self) -> memoryview:
        """Read-only view of the whole buffer."""
        return self._view

    def contains(self, offset: int, size: int) -> bool:
        """True when ``[offset, offset + size)`` lies inside the buffer."""
        return offset >= 0 and size >= 0 and offset + size <= self._size

    def require(self, offset: int, size: int) -> None:
        """Raise :class:`ParseError` unless ``[offset, offset + size)`` is in range."""
        if not self.contains(offset, size):
            raise ParseError(
                f"read of {size} byte(s) at offset {offset:#x} is outside the {self._size:#x}-byte buffer"
            )

    def u8(self, offset: int) -> int:
        self.require(offset, 1)
        return self._view[offset]

    def u16(self, offset: int, big_endian: bool = False) -> int:
        self.require(offset, 2)
        return (_U16_BE if big_endian else _U16_LE).unpack_from(self._view, offset)[0]

    def u32(self, offset: int, big_endian: bool = False) -> int:
        self.require(offset, 4)
        return (_U32_BE if big_endian else _U32_LE).unpack_from(self._view, offset)[0]

    def u64(self, offset: int, big_endian: bool = False) -> int:
        self.require(offset, 8)
        return (_U64_BE if big_endian else _U64_LE).unpack_from(self._view, offset)[0]

    def bytes_at(self, offset: int, size: int) -> bytes:
        """Exactly ``size`` bytes at ``offset``."""
        self.require(offset, size)
        return bytes(self._view[offset:offset + size])

    def read_upto(self, offset: int, size: int) -> bytes:
        """At most ``size`` bytes at ``offset`` (fewer at the end of the buffer, none outside it)."""
        if offset < 0 or size <= 0 or offset >= self._size:
            return b""
        return bytes(self._view[offset:min(self._size, offset + size)])

    def cstring(self, offset: int, max_length: int) -> bytes:
        """The NUL-terminated string at ``offset`` (terminator excluded).

        The terminator must appear within ``max_length`` bytes; otherwise the
        string is treated as malformed.
        """
        text, terminated = self.cstring_upto(offset, max_length)
        if not terminated:
            raise ParseError(f"unterminated or oversized string at offset {offset:#x}")
        return text

    def cstring_upto(self, offset: int, max_length: int) -> Tuple[bytes, bool]:
        """``(text, terminated)`` for the string at ``offset``, reading at most ``max_length`` bytes.

        Without a terminator in range the first ``max_length`` bytes (or the
        rest of the buffer) are returned with ``terminated`` set to False.
        """
        if max_length <= 0:
            raise ParseError("string max_length must be positive")
        self.require(offset, 1)
        chunk = bytes(self._view[offset:min(self._size, offset + max_length)])
        end = chunk.find(b"\x00")
        if end < 0:
            return chunk, False
        return chunk[:end], True
