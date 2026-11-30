"""The load configuration directory (``IMAGE_LOAD_CONFIG_DIRECTORY32/64``).

Only the fields triage needs are decoded: ``Size``, ``SecurityCookie``, the
SafeSEH handler table and the Control Flow Guard fields.  The structure has
grown with every Windows release, so a field counts as present only when
both ``Size`` and the directory cover it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional, Tuple

from .reader import ByteReader

__all__ = [
    "GUARD_CF_INSTRUMENTED",
    "GUARD_CF_FUNCTION_TABLE_PRESENT",
    "LoadConfig",
    "parse_load_config",
]

GUARD_CF_INSTRUMENTED = 0x00000100
GUARD_CF_FUNCTION_TABLE_PRESENT = 0x00000400
#: Directory size Windows XP requires for 32-bit images; the structure itself is larger.
XP_COMPATIBLE_SIZE = 0x40
#: Bytes of the structure read at most.
MAX_LOAD_CONFIG = 0x400

# (field, offset in PE32, offset in PE32+, pointer-sized?)
_FIELDS: Tuple[Tuple[str, int, int, bool], ...] = (
    ("security_cookie", 0x3C, 0x58, True),
    ("se_handler_table", 0x40, 0x60, True),
    ("se_handler_count", 0x44, 0x68, True),
    ("guard_cf_function_table", 0x50, 0x80, True),
    ("guard_cf_function_count", 0x54, 0x88, True),
    ("guard_flags", 0x58, 0x90, False),
)

OffsetOf = Callable[[int], Optional[int]]


@dataclass(frozen=True)
class LoadConfig:
    """Decoded fields; None means the field lies beyond ``Size`` or the data in the file."""

    rva: int
    directory_size: int
    size: int = 0
    security_cookie: Optional[int] = None
    se_handler_table: Optional[int] = None
    se_handler_count: Optional[int] = None
    guard_cf_function_table: Optional[int] = None
    guard_cf_function_count: Optional[int] = None
    guard_flags: Optional[int] = None
    problem: str = ""


def parse_load_config(reader: ByteReader, offset_of: OffsetOf, rva: int, directory_size: int,
                      pe32_plus: bool) -> LoadConfig:
    """Decode the load configuration at ``rva``; never raises for bad input."""
    offset = offset_of(rva) if rva else None
    if offset is None or not reader.contains(offset, 4):
        return LoadConfig(rva, directory_size, problem="the load configuration is not backed by file data")
    size = reader.u32(offset)
    readable = len(reader.read_upto(offset, min(MAX_LOAD_CONFIG, max(size, 4))))
    limit = min(size, readable, MAX_LOAD_CONFIG)
    values = {}
    for name, offset32, offset64, pointer in _FIELDS:
        position = offset64 if pe32_plus else offset32
        width = 8 if pointer and pe32_plus else 4
        if position + width <= limit:
            values[name] = reader.u64(offset + position) if width == 8 else reader.u32(offset + position)
    problem = ""
    if size < 8:
        problem = f"the structure's Size field is {size}"
    elif readable < size and readable < MAX_LOAD_CONFIG:
        problem = f"the structure ({size} bytes) is cut off by the end of the file"
    return LoadConfig(rva, directory_size, size, problem=problem, **values)
