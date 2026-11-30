"""Following simple control transfers from the entry point.

Packers and crypters often start with a jump to the real stub, and
incrementally linked images start with a jump thunk.  :func:`follow_entry`
decodes up to :data:`MAX_HOPS` of these one-instruction transfers (x86 and
x64): ``jmp rel32``, ``jmp rel8``, ``call rel32`` into a ``pop`` (a call used
as a jump), ``push imm32; ret`` and ``jmp [mem]`` through a pointer stored in
the image.  Every hop is translated through the section table; the chain
stops at the first instruction that is none of these, at a target without
file data, at a jump into an import slot, and at a loop.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .pe_parser import DIR_IAT, ENTRY_BYTES, PEInfo
from .reader import Buffer, ByteReader

__all__ = ["MAX_HOPS", "Hop", "EntryChain", "follow_entry", "skip_nops"]

#: Control transfers followed at most.
MAX_HOPS = 4
#: NOP bytes skipped before signatures are compared (padding before a stub).
MAX_NOPS = 16


@dataclass(frozen=True)
class Hop:
    """A transfer from ``source`` (RVA) to ``target`` (RVA) by the instruction described in ``kind``."""

    source: int
    target: int
    kind: str


@dataclass(frozen=True)
class EntryChain:
    """The hops from the entry point; ``code`` holds the bytes at the entry point and after every hop."""

    entry: int
    hops: Tuple[Hop, ...] = ()
    code: Tuple[bytes, ...] = ()
    stop: str = ""

    @property
    def final(self) -> int:
        return self.hops[-1].target if self.hops else self.entry

    def describe(self) -> str:
        return " -> ".join(f"{hop.kind} to RVA {hop.target:#x}" for hop in self.hops)


def skip_nops(code: bytes) -> int:
    """Number of leading ``nop`` (0x90) bytes, at most :data:`MAX_NOPS`."""
    count = 0
    while count < min(MAX_NOPS, len(code)) and code[count] == 0x90:
        count += 1
    return count


def _in_import_slots(pe: PEInfo, rva: int) -> bool:
    iat = pe.directory(DIR_IAT)
    if iat.rva and iat.rva <= rva < iat.rva + max(iat.size, 1):
        return True
    return False


def _decode(pe: PEInfo, reader: ByteReader, rva: int, code: bytes) -> Tuple[Optional[int], str]:
    """``(target RVA, description)`` of a transfer at ``rva`` (target None when there is none)."""
    if len(code) >= 5 and code[0] == 0xE9:
        return (rva + 5 + struct.unpack_from("<i", code, 1)[0]) & 0xFFFFFFFF, "jmp rel32"
    if len(code) >= 2 and code[0] == 0xEB:
        return (rva + 2 + struct.unpack_from("<b", code, 1)[0]) & 0xFFFFFFFF, "jmp rel8"
    if len(code) >= 5 and code[0] == 0xE8:
        displacement = struct.unpack_from("<i", code, 1)[0]
        target = (rva + 5 + displacement) & 0xFFFFFFFF
        offset = pe.rva_to_offset(target)
        first = reader.read_upto(offset, 1) if offset is not None else b""
        if displacement and first and 0x58 <= first[0] <= 0x5F:
            return target, "call rel32 into a pop"
        return None, ""
    if len(code) >= 6 and code[0] == 0x68 and code[5] == 0xC3:
        value = struct.unpack_from("<i" if pe.is_pe32_plus else "<I", code, 1)[0]
        return value - pe.image_base, "push imm32; ret"
    if len(code) >= 6 and code[0] == 0xFF and code[1] == 0x25:
        displacement = struct.unpack_from("<i" if pe.is_pe32_plus else "<I", code, 2)[0]
        slot = (rva + 6 + displacement) if pe.is_pe32_plus else displacement - pe.image_base
        if _in_import_slots(pe, slot):
            return None, "jmp through an import slot"
        offset = pe.rva_to_offset(slot) if slot >= 0 else None
        size = pe.pointer_size
        if offset is None or not reader.contains(offset, size):
            return None, ""
        pointer = reader.u64(offset) if size == 8 else reader.u32(offset)
        return pointer - pe.image_base, "jmp [pointer]"
    return None, ""


def follow_entry(pe: PEInfo, data: Buffer) -> EntryChain:
    """The chain of simple transfers starting at the entry point of ``pe`` (parsed from ``data``)."""
    reader = ByteReader(data)
    rva = pe.entry_point
    hops: List[Hop] = []
    codes: List[bytes] = []
    seen = {rva}
    stop = ""
    offset = pe.rva_to_offset(rva) if rva else None
    if offset is None:
        return EntryChain(rva, (), (), "no file data at the entry point")
    code = reader.read_upto(offset, ENTRY_BYTES)
    codes.append(code)
    while len(hops) < MAX_HOPS:
        target, kind = _decode(pe, reader, rva, code)
        if target is None:
            stop = kind
            break
        if not 0 <= target <= 0xFFFFFFFF:
            stop = f"{kind} leaves the image"
            break
        target_offset = pe.rva_to_offset(target)
        hops.append(Hop(rva, target, kind))
        if target in seen:
            stop = "the transfer loops"
            break
        if target_offset is None:
            stop = "no file data at the target"
            break
        seen.add(target)
        rva = target
        code = reader.read_upto(target_offset, ENTRY_BYTES)
        codes.append(code)
    return EntryChain(pe.entry_point, tuple(hops), tuple(codes), stop)
