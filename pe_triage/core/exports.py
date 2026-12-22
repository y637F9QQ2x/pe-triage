"""The export directory (``IMAGE_EXPORT_DIRECTORY``), read with hard limits.

Forwarded exports are recognised as pefile and the loader do it: an export
whose address lies inside the export directory is the RVA of a forwarder
string such as ``NTDLL.RtlAllocateHeap``.  Problems are listed in
:attr:`ExportDirectory.problems` instead of being raised.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from .reader import ByteReader

__all__ = ["MAX_EXPORTS", "MAX_ORDINALS", "ExportedFunction", "ExportDirectory", "parse_export_directory"]

#: Exported functions read at most (every possible ordinal).
MAX_EXPORTS = 0x10000
#: NumberOfFunctions above this cannot be valid (ordinals are 16-bit).
MAX_ORDINALS = 0x10000
#: Longest export or forwarder name read.
MAX_EXPORT_NAME = 0x200
_DIRECTORY = struct.Struct("<IIHHIIIIIII")

OffsetOf = Callable[[int], Optional[int]]


@dataclass(frozen=True)
class ExportedFunction:
    """One export: ``rva`` of the code or data, or ``forwarder`` text for forwarded exports."""

    ordinal: int
    rva: int
    name: Optional[str] = None
    forwarder: Optional[str] = None


@dataclass(frozen=True)
class ExportDirectory:
    rva: int
    size: int
    name: str = ""
    time_date_stamp: int = 0
    ordinal_base: int = 0
    number_of_functions: int = 0
    number_of_names: int = 0
    functions: Tuple[ExportedFunction, ...] = ()
    problems: Tuple[str, ...] = ()
    #: True when more exports are declared than :data:`MAX_EXPORTS` (``functions`` is then a lower bound).
    truncated: bool = False
    #: The entries of ``problems`` that say :data:`MAX_EXPORTS` was reached (a plugin limit, not damage).
    limits: Tuple[str, ...] = ()

    @property
    def forwarded(self) -> Tuple[ExportedFunction, ...]:
        return tuple(item for item in self.functions if item.forwarder is not None)


def _string(reader: ByteReader, offset: Optional[int]) -> Tuple[Optional[str], bool]:
    if offset is None or not reader.contains(offset, 1):
        return None, False
    text, terminated = reader.cstring_upto(offset, MAX_EXPORT_NAME)
    return text.decode("latin-1"), terminated


def parse_export_directory(reader: ByteReader, offset_of: OffsetOf, rva: int, size: int) -> ExportDirectory:
    """Decode the export directory at ``rva``; never raises for bad input."""
    offset = offset_of(rva) if rva else None
    if offset is None or not reader.contains(offset, _DIRECTORY.size):
        return ExportDirectory(rva, size, problems=("the export directory is not backed by file data",))
    (_, stamp, _, _, name_rva, base, count, names, functions_rva, names_rva,
     ordinals_rva) = _DIRECTORY.unpack_from(reader.view, offset)
    problems: List[str] = []
    name, terminated = _string(reader, offset_of(name_rva) if name_rva else None)
    if name_rva and name is None:
        problems.append(f"the DLL name at RVA {name_rva:#x} is not backed by file data")
    elif name_rva and not terminated:
        problems.append(f"the DLL name is not terminated within {MAX_EXPORT_NAME} bytes")
    if count > MAX_ORDINALS:
        problems.append(f"NumberOfFunctions is {count} (more than the {MAX_ORDINALS} possible ordinals)")
    if names > count:
        problems.append(f"NumberOfNames ({names}) is larger than NumberOfFunctions ({count})")
    read_count = min(count, MAX_EXPORTS)
    limits: List[str] = []
    if count > MAX_EXPORTS and count <= MAX_ORDINALS:
        limits.append(f"{count} exports declared; only the first {MAX_EXPORTS} are read")
        problems.append(limits[-1])
    names_by_index: Dict[int, str] = {}
    cut_names = 0
    for index in range(min(names, MAX_EXPORTS)):
        name_slot = offset_of(names_rva + 4 * index) if names_rva else None
        ordinal_slot = offset_of(ordinals_rva + 2 * index) if ordinals_rva else None
        if name_slot is None or ordinal_slot is None or not reader.contains(name_slot, 4) \
                or not reader.contains(ordinal_slot, 2):
            problems.append(f"export name table entry {index} is not backed by file data")
            break
        text, terminated = _string(reader, offset_of(reader.u32(name_slot)))
        if text is None:
            problems.append(f"export name {index} is not backed by file data")
            continue
        if not terminated:
            cut_names += 1
        names_by_index.setdefault(reader.u16(ordinal_slot), text)
    if cut_names:
        problems.append(f"{cut_names} export name(s) are not terminated within {MAX_EXPORT_NAME} bytes and are cut short")
    exported: List[ExportedFunction] = []
    cut_forwarders = 0
    for index in range(read_count):
        slot = offset_of(functions_rva + 4 * index) if functions_rva else None
        if slot is None or not reader.contains(slot, 4):
            problems.append(f"export address table entry {index} is not backed by file data")
            break
        target = reader.u32(slot)
        if target == 0:
            continue  # unused ordinal
        forwarder = None
        if rva <= target < rva + size:
            forwarder, terminated = _string(reader, offset_of(target))
            if forwarder is not None and not terminated:
                cut_forwarders += 1
            forwarder = forwarder if forwarder is not None else ""
        exported.append(ExportedFunction((base + index) & 0xFFFFFFFF, target, names_by_index.get(index), forwarder))
    if cut_forwarders:
        problems.append(f"{cut_forwarders} forwarder string(s) are not terminated within {MAX_EXPORT_NAME} bytes "
                        "and are cut short")
    return ExportDirectory(rva, size, name or "", stamp, base, count, names, tuple(exported), tuple(problems),
                           count > MAX_EXPORTS, tuple(limits))
