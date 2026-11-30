"""The CLR runtime header (``IMAGE_COR20_HEADER``) and the metadata root of .NET assemblies.

A data directory entry 14 alone does not make an image managed: the CLR
loader requires a header of at least 72 bytes whose metadata directory points
at a metadata root with the ``BSJB`` signature.  :func:`parse_clr_header`
checks exactly that; :attr:`ClrHeader.problems` lists the reasons a header is
not valid (empty for a real assembly), and :attr:`ClrHeader.notes` lists
oddities of the metadata stream table that obfuscators produce.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .reader import ByteReader

__all__ = [
    "COMIMAGE_FLAGS_ILONLY",
    "COMIMAGE_FLAGS_32BITREQUIRED",
    "COMIMAGE_FLAGS_IL_LIBRARY",
    "COMIMAGE_FLAGS_STRONGNAMESIGNED",
    "COMIMAGE_FLAGS_NATIVE_ENTRYPOINT",
    "COMIMAGE_FLAGS_32BITPREFERRED",
    "CLR_HEADER_SIZE",
    "METADATA_SIGNATURE",
    "MAX_STREAMS",
    "ClrStream",
    "ClrHeader",
    "parse_clr_header",
    "clr_flag_names",
]

COMIMAGE_FLAGS_ILONLY = 0x00000001
COMIMAGE_FLAGS_32BITREQUIRED = 0x00000002
COMIMAGE_FLAGS_IL_LIBRARY = 0x00000004
COMIMAGE_FLAGS_STRONGNAMESIGNED = 0x00000008
COMIMAGE_FLAGS_NATIVE_ENTRYPOINT = 0x00000010
COMIMAGE_FLAGS_TRACKDEBUGDATA = 0x00010000
COMIMAGE_FLAGS_32BITPREFERRED = 0x00020000

_FLAG_NAMES: Tuple[Tuple[int, str], ...] = (
    (COMIMAGE_FLAGS_ILONLY, "ILONLY"),
    (COMIMAGE_FLAGS_32BITREQUIRED, "32BITREQUIRED"),
    (COMIMAGE_FLAGS_IL_LIBRARY, "IL_LIBRARY"),
    (COMIMAGE_FLAGS_STRONGNAMESIGNED, "STRONGNAMESIGNED"),
    (COMIMAGE_FLAGS_NATIVE_ENTRYPOINT, "NATIVE_ENTRYPOINT"),
    (COMIMAGE_FLAGS_TRACKDEBUGDATA, "TRACKDEBUGDATA"),
    (COMIMAGE_FLAGS_32BITPREFERRED, "32BITPREFERRED"),
)

#: ``sizeof(IMAGE_COR20_HEADER)``.
CLR_HEADER_SIZE = 0x48
#: ``"BSJB"`` as a little-endian DWORD.
METADATA_SIGNATURE = 0x424A5342
#: Stream headers read at most.
MAX_STREAMS = 32
#: Longest metadata version string (ECMA-335 II.24.2.1).
MAX_VERSION_LENGTH = 255
#: Longest stream name including the terminator (ECMA-335 II.24.2.2).
MAX_STREAM_NAME = 32
_STANDARD_STREAMS = frozenset({"#~", "#-", "#Strings", "#US", "#GUID", "#Blob", "#Pdb", "#JTD", "#Schema"})
_HEADER = struct.Struct("<IHH" + "II" + "II" + "II" + "II" + "II" + "II" + "II" + "II")

OffsetOf = Callable[[int], Optional[int]]


def clr_flag_names(flags: int) -> List[str]:
    """Names of the ``COMIMAGE_FLAGS_*`` bits set in ``flags`` (unknown bits as hex)."""
    names = [name for bit, name in _FLAG_NAMES if flags & bit]
    rest = flags & ~sum(bit for bit, _ in _FLAG_NAMES)
    if rest:
        names.append(f"{rest:#x}")
    return names


@dataclass(frozen=True)
class ClrStream:
    """One metadata stream: ``offset`` is relative to the metadata root."""

    name: str
    offset: int
    size: int


@dataclass(frozen=True)
class ClrHeader:
    """A decoded CLR header; ``problems`` is empty when the CLR loader would accept it."""

    directory_rva: int
    directory_size: int
    cb: int = 0
    major_runtime_version: int = 0
    minor_runtime_version: int = 0
    metadata_rva: int = 0
    metadata_size: int = 0
    flags: int = 0
    entry_point: int = 0
    resources: Tuple[int, int] = (0, 0)
    strong_name_signature: Tuple[int, int] = (0, 0)
    vtable_fixups: Tuple[int, int] = (0, 0)
    managed_native_header: Tuple[int, int] = (0, 0)
    metadata_offset: Optional[int] = None
    metadata_version: str = ""
    streams: Tuple[ClrStream, ...] = ()
    problems: Tuple[str, ...] = ()
    notes: Tuple[str, ...] = ()

    @property
    def valid(self) -> bool:
        return not self.problems

    @property
    def il_only(self) -> bool:
        return bool(self.flags & COMIMAGE_FLAGS_ILONLY)

    @property
    def native_entry_point(self) -> bool:
        return bool(self.flags & COMIMAGE_FLAGS_NATIVE_ENTRYPOINT)

    @property
    def runtime_version(self) -> str:
        return f"{self.major_runtime_version}.{self.minor_runtime_version}"

    def stream(self, name: str) -> Optional[Tuple[int, int]]:
        """``(file offset, size)`` of the first stream called ``name`` (None when absent)."""
        if self.metadata_offset is None:
            return None
        for item in self.streams:
            if item.name == name:
                return self.metadata_offset + item.offset, item.size
        return None


def _streams(reader: ByteReader, root: int, size: int, count: int, start: int,
             notes: List[str]) -> Tuple[List[ClrStream], Optional[str]]:
    streams: List[ClrStream] = []
    position = start
    limit = root + size
    if count > MAX_STREAMS:
        notes.append(f"{count} metadata streams declared (5 is standard); only {MAX_STREAMS} are read")
        count = MAX_STREAMS
    for index in range(count):
        if position + 8 > limit or not reader.contains(position, 8):
            return streams, f"stream header {index} lies outside the metadata"
        offset, length = struct.unpack_from("<II", reader.view, position)
        name_bytes = reader.read_upto(position + 8, min(MAX_STREAM_NAME, max(0, limit - position - 8)))
        end = name_bytes.find(b"\x00")
        if end < 0:
            return streams, f"name of stream header {index} is not terminated within {MAX_STREAM_NAME} bytes"
        name = name_bytes[:end].decode("latin-1")
        if offset + length > size:
            notes.append(f"stream {name!r} ({offset:#x}+{length:#x}) extends beyond the metadata ({size:#x} bytes)")
            length = max(0, min(length, size - offset)) if offset < size else 0
        streams.append(ClrStream(name, offset, length))
        position += 8 + ((end + 1 + 3) & ~3)
    return streams, None


def _stream_notes(streams: List[ClrStream], notes: List[str]) -> None:
    names = [item.name for item in streams]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        notes.append("duplicate metadata streams: " + ", ".join(repr(name) for name in duplicates))
    unknown = [name for name in names if name not in _STANDARD_STREAMS]
    if unknown:
        notes.append("non-standard metadata streams: " + ", ".join(repr(name) for name in unknown[:8]))
    if "#~" in names and "#-" in names:
        notes.append("both the compressed (#~) and the uncompressed (#-) table stream are present")
    if len(names) > 5 and not duplicates and not unknown:
        notes.append(f"{len(names)} metadata streams (5 is standard)")


def parse_clr_header(reader: ByteReader, offset_of: OffsetOf, rva: int, size: int) -> ClrHeader:
    """Decode the CLR header at ``rva`` (directory size ``size``); never raises for bad input."""
    problems: List[str] = []
    notes: List[str] = []
    offset = offset_of(rva) if rva else None
    if offset is None or not reader.contains(offset, _HEADER.size):
        return ClrHeader(rva, size, problems=("the CLR header is not backed by file data",))
    values = _HEADER.unpack_from(reader.view, offset)
    cb, major, minor, md_rva, md_size, flags, entry = values[:7]
    # Resources, StrongNameSignature, CodeManagerTable, VTableFixups, ExportAddressTableJumps, ManagedNativeHeader
    pairs = [(values[index], values[index + 1]) for index in range(7, 19, 2)]
    if size < CLR_HEADER_SIZE:
        notes.append(f"the COM descriptor directory is {size} bytes (the header has {CLR_HEADER_SIZE})")
    if cb < CLR_HEADER_SIZE:
        problems.append(f"header size field cb is {cb:#x} (at least {CLR_HEADER_SIZE:#x} is required)")
    elif cb != CLR_HEADER_SIZE:
        notes.append(f"header size field cb is {cb:#x} ({CLR_HEADER_SIZE:#x} is standard)")
    header = dict(
        directory_rva=rva, directory_size=size, cb=cb, major_runtime_version=major, minor_runtime_version=minor,
        metadata_rva=md_rva, metadata_size=md_size, flags=flags, entry_point=entry, resources=pairs[0],
        strong_name_signature=pairs[1], vtable_fixups=pairs[3], managed_native_header=pairs[5],
    )
    root = offset_of(md_rva) if md_rva and md_size else None
    version = ""
    streams: List[ClrStream] = []
    if not md_rva or not md_size:
        problems.append("the metadata directory is empty")
    elif root is None or not reader.contains(root, 16):
        problems.append(f"the metadata at RVA {md_rva:#x} is not backed by file data")
    elif reader.u32(root) != METADATA_SIGNATURE:
        problems.append(f"the metadata at RVA {md_rva:#x} does not start with the BSJB signature")
    else:
        available = min(md_size, len(reader) - root)
        length = reader.u32(root + 12)
        if length > MAX_VERSION_LENGTH + 1 or 16 + length + 4 > available:
            problems.append(f"the metadata version string length {length} is invalid")
        else:
            raw = reader.read_upto(root + 16, length)
            version = raw.split(b"\x00", 1)[0].decode("latin-1")
            count = reader.u16(root + 16 + length + 2)
            streams, problem = _streams(reader, root, available, count, root + 16 + length + 4, notes)
            if problem:
                notes.append(problem)
            names = {item.name for item in streams}
            if "#~" not in names and "#-" not in names:
                problems.append("the metadata has no table stream (#~ or #-)")
            _stream_notes(streams, notes)
    return ClrHeader(metadata_offset=root, metadata_version=version, streams=tuple(streams),
                     problems=tuple(problems), notes=tuple(notes), **header)  # type: ignore[arg-type]
