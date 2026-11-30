"""The Rich header: the build-tool table that Microsoft's linker writes after the DOS stub.

Layout (every DWORD XORed with a key)::

    "DanS" ^ key, key, key, key          (the three zero DWORDs encode to the key)
    comp_id ^ key, count ^ key           (one pair per tool: comp_id = product << 16 | build)
    ...
    "Rich", key                          (marker and key are stored in clear)

The key is a checksum over the DOS header and stub (skipping ``e_lfanew``)
and over the decoded entries; :attr:`RichHeader.checksum_valid` reports
whether the stored key matches that checksum, which it does for every header
written by link.exe and not for most hand-edited or forged ones.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from .errors import ParseError
from .reader import Buffer, ByteReader

__all__ = [
    "DANS",
    "RICH_MARKER",
    "MAX_RICH_SCAN",
    "MAX_RICH_ENTRIES",
    "RichEntry",
    "RichHeader",
    "parse_rich_header",
    "compute_rich_checksum",
]

DANS = 0x536E6144  # "DanS" as a little-endian DWORD
RICH_MARKER = b"Rich"
#: Bytes before the PE header that are searched for the marker.
MAX_RICH_SCAN = 0x10000
#: Entries decoded at most.
MAX_RICH_ENTRIES = 1024
#: "Rich" markers tried at most (the first one with a valid DanS start wins).
MAX_RICH_CANDIDATES = 16
_DOS_HEADER_SIZE = 0x40
_DWORD = struct.Struct("<I")


@dataclass(frozen=True)
class RichEntry:
    """One tool record: product id, build number and number of objects it produced."""

    tool_id: int
    version: int
    count: int

    @property
    def comp_id(self) -> int:
        """The packed ``@comp.id`` value (``tool_id << 16 | version``)."""
        return (self.tool_id << 16) | self.version


@dataclass(frozen=True)
class RichHeader:
    """A decoded Rich header.

    ``offset`` is the file offset of the ``DanS`` DWORD and ``end`` the offset
    just after the key that follows ``Rich``.  ``clear_data`` holds the
    decoded bytes from ``DanS`` up to the marker; its MD5 is the "Rich header
    hash" that pefile's ``get_rich_header_hash()`` and VirusTotal report.
    """

    entries: Tuple[RichEntry, ...]
    checksum_valid: bool
    key: int
    computed_checksum: int
    offset: int
    end: int
    padding_valid: bool
    clear_data: bytes

    @property
    def richhash(self) -> str:
        return hashlib.md5(self.clear_data, usedforsecurity=False).hexdigest()


def _rol32(value: int, count: int) -> int:
    count %= 32
    value &= 0xFFFFFFFF
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def compute_rich_checksum(prefix: Buffer, entries: Sequence[RichEntry]) -> int:
    """The checksum link.exe stores as the key.

    ``prefix`` is the file content before the ``DanS`` DWORD (its length is
    the header offset).  Bytes 0x3C-0x3F (``e_lfanew``) are skipped; every
    other byte is rotated left by its offset, every comp_id by its count.
    """
    view = ByteReader(prefix).view
    checksum = len(view)
    for index, value in enumerate(view):
        if 0x3C <= index < 0x40:
            continue
        checksum += _rol32(value, index)
    for entry in entries:
        checksum += _rol32(entry.comp_id, entry.count)
    return checksum & 0xFFFFFFFF


def _decode_at(reader: ByteReader, marker: int) -> Optional[RichHeader]:
    """Decode the header whose ``Rich`` marker is at ``marker`` (None if no DanS start is found)."""
    if not reader.contains(marker, 8):
        return None
    key = reader.u32(marker + 4)
    lowest = max(_DOS_HEADER_SIZE, marker - 16 - 8 * MAX_RICH_ENTRIES)
    start = None
    for position in range(marker - 16, lowest - 1, -4):
        if reader.u32(position) ^ key == DANS:
            start = position
            break
    if start is None or (marker - start - 16) % 8:
        return None
    entries: List[RichEntry] = []
    for position in range(start + 16, marker, 8):
        comp_id = reader.u32(position) ^ key
        count = reader.u32(position + 4) ^ key
        entries.append(RichEntry(comp_id >> 16, comp_id & 0xFFFF, count))
    padding_valid = all(reader.u32(start + 4 * index) == key for index in (1, 2, 3))
    key_bytes = _DWORD.pack(key)
    raw = reader.bytes_at(start, marker - start)
    clear = bytes(value ^ key_bytes[index % 4] for index, value in enumerate(raw))
    computed = compute_rich_checksum(reader.view[:start], entries)
    return RichHeader(
        entries=tuple(entries),
        checksum_valid=computed == key,
        key=key,
        computed_checksum=computed,
        offset=start,
        end=marker + 8,
        padding_valid=padding_valid,
        clear_data=clear,
    )


def parse_rich_header(data: Buffer) -> Optional[RichHeader]:
    """Find and decode the Rich header of ``data`` (a whole file or at least its headers).

    Returns None when the file has no Rich header (for example files built by
    other linkers, or headers that were wiped).  Raises :class:`ParseError`
    when ``data`` does not even start with a DOS header.
    """
    reader = ByteReader(data)
    if len(reader) < _DOS_HEADER_SIZE or reader.bytes_at(0, 2) != b"MZ":
        raise ParseError("no DOS header (MZ) at the start of the data")
    limit = min(reader.u32(0x3C), len(reader), MAX_RICH_SCAN)
    if limit <= _DOS_HEADER_SIZE + 16:
        return None
    region = bytes(reader.view[:limit])
    marker = region.find(RICH_MARKER, _DOS_HEADER_SIZE + 16)
    tried = 0
    while marker != -1 and tried < MAX_RICH_CANDIDATES:
        tried += 1
        if marker + 8 <= limit:
            header = _decode_at(reader, marker)
            if header is not None:
                return header
        marker = region.find(RICH_MARKER, marker + 1)
    return None
