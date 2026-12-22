"""The PE image checksum (``IMAGE_OPTIONAL_HEADER.CheckSum``).

This is the algorithm of ``CheckSumMappedFile`` in imagehlp.dll: a 16-bit
one's-complement sum over the whole file (an odd final byte is padded with a
zero byte), from which the two 16-bit halves of the stored CheckSum field are
subtracted again with borrow, plus the file length.
"""

from __future__ import annotations

import array
import sys
from typing import Callable, Optional

from .errors import ParseError
from .reader import Buffer, ByteReader

__all__ = ["CHECKSUM_FIELD_OFFSET", "compute_pe_checksum", "checksum_field_offset"]

#: Offset of the CheckSum field from the start of the optional header (PE32 and PE32+).
CHECKSUM_FIELD_OFFSET = 64

_CHUNK = 1 << 20  # bytes summed per step; a multiple of every word size used below
_POLL_EVERY = 16  # chunks summed between two cancellation polls
_WORD_CODE = next((code for code in ("I", "L") if array.array(code).itemsize == 4), "H")


def checksum_field_offset(e_lfanew: int) -> int:
    """File offset of the CheckSum field for a PE header at ``e_lfanew``."""
    return e_lfanew + 4 + 20 + CHECKSUM_FIELD_OFFSET


def _fold(value: int) -> int:
    """Fold carries into the low 16 bits (one's-complement addition)."""
    while value > 0xFFFF:
        value = (value & 0xFFFF) + (value >> 16)
    return value


def _word_sum(data: memoryview, code: str = _WORD_CODE, poll: Optional[Callable[[], None]] = None) -> int:
    """Sum of the little-endian words of ``data``; a short final word is padded with zeros.

    Words are 32 bits wide where the platform has a 4-byte array type (16 bits
    otherwise).  Both widths fold to the same 16-bit one's-complement sum,
    because 2**16 is congruent to 1 modulo 0xFFFF.
    """
    width = array.array(code).itemsize
    total = 0
    size = len(data)
    whole = size - size % width
    for number, start in enumerate(range(0, whole, _CHUNK)):
        if poll is not None and number and number % _POLL_EVERY == 0:
            poll()
        words = array.array(code)
        words.frombytes(data[start:min(start + _CHUNK, whole)])
        if sys.byteorder != "little":  # pragma: no cover - big-endian hosts only
            words.byteswap()
        total += sum(words)
    if whole < size:
        total += int.from_bytes(bytes(data[whole:]) + bytes(width - (size - whole)), "little")
    return total


def _folded_sum(data: memoryview, poll: Optional[Callable[[], None]] = None) -> int:
    """``_fold(_word_sum(data))``, computed with one big-integer remainder per chunk.

    A chunk read as one little-endian integer is congruent to the sum of its
    16-bit words modulo 0xFFFF (2**16 is congruent to 1), and every chunk
    starts at an even offset, so the residues of the chunks add up to the
    residue of the whole word sum (an odd final byte is the low byte of a
    zero-padded word, as in :func:`_word_sum`).  The folded sum is 0 only for
    an all-zero buffer and otherwise lies in 1..0xFFFF, so a residue of 0
    stands for 0xFFFF.
    """
    residue = 0
    nonzero = False
    for number, start in enumerate(range(0, len(data), _CHUNK)):
        if poll is not None and number and number % _POLL_EVERY == 0:
            poll()
        value = int.from_bytes(data[start:start + _CHUNK], "little")
        if value:
            nonzero = True
            residue = (residue + value % 0xFFFF) % 0xFFFF
    if not nonzero:
        return 0
    return residue or 0xFFFF


def compute_pe_checksum(data: Buffer, field_offset: int, poll: Optional[Callable[[], None]] = None) -> int:
    """Checksum of ``data`` with the stored CheckSum field at file offset ``field_offset``.

    Raises :class:`ParseError` when the field does not lie inside ``data``.
    ``poll`` (when given) is called between chunks so that long sums can be cancelled.
    """
    view = ByteReader(data).view
    size = len(view)
    if field_offset < 0 or field_offset + 4 > size:
        raise ParseError(f"CheckSum field at offset {field_offset:#x} is outside the {size:#x}-byte file")
    partial = _folded_sum(view, poll)
    stored = int.from_bytes(view[field_offset:field_offset + 4], "little")
    for half in (stored & 0xFFFF, stored >> 16):
        # 16-bit arithmetic, as CheckSumMappedFile produces it: subtract with borrow
        if partial < half:
            partial = (partial - 1) & 0xFFFF
        partial = (partial - half) & 0xFFFF
    return (partial + size) & 0xFFFFFFFF
