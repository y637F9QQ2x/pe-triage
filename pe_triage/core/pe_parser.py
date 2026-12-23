"""Lightweight PE parser: exactly the headers and tables that triage needs.

:func:`parse_pe` reads the DOS header, the PE signature, the COFF file header,
the optional header (PE32 and PE32+), the data directories, the section table,
the import and delay-import directories, the export directory, the resource
tree, the debug directory (for the PDB path and the reproducible-build
marker), the load configuration, the CLR header of .NET assemblies and the
bytes at the entry point.

Only the structures that make a file unusable as a PE image (missing ``MZ`` or
``PE`` signature, unreadable COFF header, unknown optional-header magic) raise
:class:`~.errors.ParseError`.  Everything after that degrades gracefully: a
damaged table is skipped or cut short and a message is added to
:attr:`PEInfo.warnings`, so that a damaged or deliberately malformed sample
can still be triaged.

All counts and string lengths read from the file are capped (see the ``MAX_*``
constants), and RVA-to-file-offset translation follows the same rules as the
``pefile`` module (section starts rounded down to the alignment, raw pointers
rounded down to 512 bytes).
"""

from __future__ import annotations

import bisect
import heapq
import struct
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, List, Mapping, Optional, Sequence, Tuple, Union

from .clr import ClrHeader, parse_clr_header
from .errors import ParseError
from .exports import ExportDirectory, parse_export_directory
from .loadconfig import LoadConfig, parse_load_config
from .reader import Buffer, ByteReader
from .resources import ResourceTree, parse_resources

__all__ = [
    "MAX_SECTIONS",
    "MAX_IMPORT_DESCRIPTORS",
    "MAX_IMPORTED_FUNCTIONS",
    "MAX_NAME_LENGTH",
    "MAX_DEBUG_ENTRIES",
    "MAX_WARNINGS",
    "ENTRY_BYTES",
    "PE32_MAGIC",
    "PE32_PLUS_MAGIC",
    "IMAGE_FILE_DLL",
    "IMAGE_FILE_EXECUTABLE_IMAGE",
    "IMAGE_FILE_RELOCS_STRIPPED",
    "FILE_CHARACTERISTICS",
    "DLL_CHARACTERISTICS",
    "flag_names",
    "SCN_CNT_CODE",
    "SCN_CNT_INITIALIZED_DATA",
    "SCN_CNT_UNINITIALIZED_DATA",
    "SCN_MEM_EXECUTE",
    "SCN_MEM_READ",
    "SCN_MEM_WRITE",
    "DIR_EXPORT",
    "DIR_IMPORT",
    "DIR_RESOURCE",
    "DIR_EXCEPTION",
    "DIR_SECURITY",
    "DIR_BASERELOC",
    "DIR_DEBUG",
    "DIR_ARCHITECTURE",
    "DIR_GLOBALPTR",
    "DIR_BOUND_IMPORT",
    "DIR_RESERVED",
    "DIR_TLS",
    "DIR_LOAD_CONFIG",
    "DIR_IAT",
    "DIR_DELAY_IMPORT",
    "DIR_COM_DESCRIPTOR",
    "DIRECTORY_NAMES",
    "DEBUG_TYPE_CODEVIEW",
    "DEBUG_TYPE_REPRO",
    "MACHINE_NAMES",
    "SUBSYSTEM_NAMES",
    "FileHeader",
    "OptionalHeader",
    "DataDirectory",
    "Section",
    "ImportedFunction",
    "ImportedDll",
    "DebugEntry",
    "PEInfo",
    "parse_pe",
    "machine_name",
    "subsystem_name",
]

# ---------------------------------------------------------------------------
# limits
# ---------------------------------------------------------------------------

#: Section headers read at most (pefile uses the same limit).
MAX_SECTIONS = 2048
#: Import descriptors read at most.
MAX_IMPORT_DESCRIPTORS = 4096
#: Imported functions read at most, over all DLLs.
MAX_IMPORTED_FUNCTIONS = 0x2000
#: Longest DLL or function name that is read (pefile uses the same limit).
MAX_NAME_LENGTH = 0x200
#: Debug directory entries read at most.
MAX_DEBUG_ENTRIES = 64
#: Longest PDB path that is read.
MAX_PDB_PATH = 1024
#: Warnings kept per file; later ones are summarised in one line.
MAX_WARNINGS = 64
#: Bytes captured at the entry point for signature matching.
ENTRY_BYTES = 64
#: Descriptors without a readable name or thunk table tolerated before the import directory is abandoned.
MAX_IMPORT_FAILURES = 8
#: Longest long section name read from the COFF string table.
MAX_LONG_SECTION_NAME = 256

# ---------------------------------------------------------------------------
# format constants
# ---------------------------------------------------------------------------

PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B

IMAGE_FILE_RELOCS_STRIPPED = 0x0001
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_DLL = 0x2000

FILE_CHARACTERISTICS: Tuple[Tuple[int, str], ...] = (
    (0x0001, "RELOCS_STRIPPED"), (0x0002, "EXECUTABLE_IMAGE"), (0x0004, "LINE_NUMS_STRIPPED"),
    (0x0008, "LOCAL_SYMS_STRIPPED"), (0x0010, "AGGRESSIVE_WS_TRIM"), (0x0020, "LARGE_ADDRESS_AWARE"),
    (0x0080, "BYTES_REVERSED_LO"), (0x0100, "32BIT_MACHINE"), (0x0200, "DEBUG_STRIPPED"),
    (0x0400, "REMOVABLE_RUN_FROM_SWAP"), (0x0800, "NET_RUN_FROM_SWAP"), (0x1000, "SYSTEM"), (0x2000, "DLL"),
    (0x4000, "UP_SYSTEM_ONLY"), (0x8000, "BYTES_REVERSED_HI"),
)
DLL_CHARACTERISTICS: Tuple[Tuple[int, str], ...] = (
    (0x0020, "HIGH_ENTROPY_VA"), (0x0040, "DYNAMIC_BASE"), (0x0080, "FORCE_INTEGRITY"), (0x0100, "NX_COMPAT"),
    (0x0200, "NO_ISOLATION"), (0x0400, "NO_SEH"), (0x0800, "NO_BIND"), (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"), (0x4000, "GUARD_CF"), (0x8000, "TERMINAL_SERVER_AWARE"),
)
DLLCHAR_HIGH_ENTROPY_VA = 0x0020
DLLCHAR_DYNAMIC_BASE = 0x0040
DLLCHAR_FORCE_INTEGRITY = 0x0080
DLLCHAR_NX_COMPAT = 0x0100
DLLCHAR_NO_SEH = 0x0400
DLLCHAR_GUARD_CF = 0x4000

SCN_CNT_CODE = 0x00000020
SCN_CNT_INITIALIZED_DATA = 0x00000040
SCN_CNT_UNINITIALIZED_DATA = 0x00000080
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_EXCEPTION = 3
DIR_SECURITY = 4
DIR_BASERELOC = 5
DIR_DEBUG = 6
DIR_ARCHITECTURE = 7
DIR_GLOBALPTR = 8
DIR_TLS = 9
DIR_LOAD_CONFIG = 10
DIR_BOUND_IMPORT = 11
DIR_IAT = 12
DIR_DELAY_IMPORT = 13
DIR_COM_DESCRIPTOR = 14
DIR_RESERVED = 15

DIRECTORY_NAMES: Tuple[str, ...] = (
    "export", "import", "resource", "exception", "security", "basereloc", "debug", "architecture",
    "globalptr", "tls", "load_config", "bound_import", "iat", "delay_import", "com_descriptor", "reserved",
)

DEBUG_TYPE_CODEVIEW = 2
DEBUG_TYPE_REPRO = 16

MACHINE_NAMES: Mapping[int, str] = MappingProxyType({
    0x0000: "unknown",
    0x014C: "x86",
    0x0166: "MIPS R4000",
    0x01A2: "Hitachi SH3",
    0x01A6: "Hitachi SH4",
    0x01C0: "ARM",
    0x01C2: "ARM Thumb",
    0x01C4: "ARMv7 Thumb-2",
    0x01F0: "PowerPC",
    0x0200: "IA-64",
    0x0EBC: "EFI byte code",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
    0x6232: "LoongArch 32",
    0x6264: "LoongArch 64",
    0x8664: "x64",
    0xA641: "ARM64EC",
    0xA64E: "ARM64X",
    0xAA64: "ARM64",
})

SUBSYSTEM_NAMES: Mapping[int, str] = MappingProxyType({
    0: "unknown",
    1: "native",
    2: "Windows GUI",
    3: "Windows console",
    5: "OS/2 console",
    7: "POSIX console",
    8: "native Win9x driver",
    9: "Windows CE GUI",
    10: "EFI application",
    11: "EFI boot service driver",
    12: "EFI runtime driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows boot application",
})

_COFF = struct.Struct("<HHIIIHH")
_SECTION = struct.Struct("<8sIIIIIIHHI")
_DATA_DIRECTORY = struct.Struct("<II")
_IMPORT_DESCRIPTOR = struct.Struct("<IIIII")
_DELAY_DESCRIPTOR = struct.Struct("<IIIIIIII")
_DEBUG_ENTRY = struct.Struct("<IIHHIIII")
_OPTIONAL32 = struct.Struct("<HBB" + "I" * 9 + "H" * 6 + "I" * 4 + "HH" + "I" * 6)
_OPTIONAL64 = struct.Struct("<HBB" + "I" * 5 + "Q" + "II" + "H" * 6 + "I" * 4 + "HH" + "Q" * 4 + "II")
_COFF_SYMBOL_SIZE = 18


def machine_name(machine: int) -> str:
    """Human-readable name of a COFF ``Machine`` value."""
    return MACHINE_NAMES.get(machine, f"unknown ({machine:#06x})")


def subsystem_name(subsystem: int) -> str:
    """Human-readable name of an optional-header ``Subsystem`` value."""
    return SUBSYSTEM_NAMES.get(subsystem, f"unknown ({subsystem})")


def flag_names(value: int, table: Sequence[Tuple[int, str]]) -> List[str]:
    """Names of the bits of ``value`` listed in ``table``; other set bits are shown in hex."""
    names = [name for bit, name in table if value & bit]
    rest = value & ~sum(bit for bit, _ in table)
    if rest:
        names.append(f"{rest:#x}")
    return names


# ---------------------------------------------------------------------------
# models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FileHeader:
    """The COFF file header (``IMAGE_FILE_HEADER``)."""

    machine: int
    number_of_sections: int
    time_date_stamp: int
    pointer_to_symbol_table: int
    number_of_symbols: int
    size_of_optional_header: int
    characteristics: int


@dataclass(frozen=True)
class OptionalHeader:
    """The fixed part of ``IMAGE_OPTIONAL_HEADER32`` / ``IMAGE_OPTIONAL_HEADER64``.

    ``base_of_data`` is 0 for PE32+ images, which do not have the field.
    """

    magic: int
    major_linker_version: int
    minor_linker_version: int
    size_of_code: int
    size_of_initialized_data: int
    size_of_uninitialized_data: int
    address_of_entry_point: int
    base_of_code: int
    base_of_data: int
    image_base: int
    section_alignment: int
    file_alignment: int
    major_operating_system_version: int
    minor_operating_system_version: int
    major_image_version: int
    minor_image_version: int
    major_subsystem_version: int
    minor_subsystem_version: int
    win32_version_value: int
    size_of_image: int
    size_of_headers: int
    checksum: int
    subsystem: int
    dll_characteristics: int
    size_of_stack_reserve: int
    size_of_stack_commit: int
    size_of_heap_reserve: int
    size_of_heap_commit: int
    loader_flags: int
    number_of_rva_and_sizes: int

    @property
    def is_pe32_plus(self) -> bool:
        return self.magic == PE32_PLUS_MAGIC

    @property
    def linker_version(self) -> str:
        """``"major.minor"`` as tools such as dumpbin print it (for example ``14.29``)."""
        return f"{self.major_linker_version}.{self.minor_linker_version}"


@dataclass(frozen=True)
class DataDirectory:
    """One ``IMAGE_DATA_DIRECTORY`` entry (``rva`` is a file offset for the security directory)."""

    index: int
    rva: int
    size: int

    @property
    def name(self) -> str:
        return DIRECTORY_NAMES[self.index] if 0 <= self.index < len(DIRECTORY_NAMES) else f"directory{self.index}"

    @property
    def present(self) -> bool:
        return self.rva != 0


@dataclass(frozen=True)
class Section:
    """One section header.  ``name`` is the display name (long names resolved), ``raw_name`` the 8 stored bytes."""

    index: int
    name: str
    raw_name: bytes
    virtual_size: int
    virtual_address: int
    size_of_raw_data: int
    pointer_to_raw_data: int
    characteristics: int

    @property
    def short_name(self) -> str:
        """The stored 8-byte name without trailing NUL bytes (what packers write)."""
        return self.raw_name.rstrip(b"\x00").decode("latin-1")

    @property
    def readable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_READ)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_WRITE)

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_EXECUTE)

    @property
    def contains_code(self) -> bool:
        return bool(self.characteristics & SCN_CNT_CODE)

    @property
    def flags(self) -> str:
        """``R``/``W``/``X`` protection letters, ``-`` where a permission is missing."""
        return ("R" if self.readable else "-") + ("W" if self.writable else "-") + ("X" if self.executable else "-")

    def raw_range(self, file_size: int) -> Tuple[int, int]:
        """``[start, end)`` of the section's raw data clamped to a file of ``file_size`` bytes."""
        start = min(self.pointer_to_raw_data, file_size)
        end = min(self.pointer_to_raw_data + self.size_of_raw_data, file_size)
        return start, max(start, end)


@dataclass(frozen=True)
class ImportedFunction:
    """An imported function: by ``name`` (with its ``hint``) or by ``ordinal`` (``name`` is None)."""

    name: Optional[str]
    ordinal: Optional[int] = None
    hint: Optional[int] = None

    @property
    def by_ordinal(self) -> bool:
        return self.name is None


@dataclass(frozen=True)
class ImportedDll:
    """The functions imported from one DLL, in import-table order."""

    name: str
    functions: Tuple[ImportedFunction, ...]


@dataclass(frozen=True)
class DebugEntry:
    """One ``IMAGE_DEBUG_DIRECTORY`` entry."""

    type: int
    time_date_stamp: int
    size_of_data: int
    address_of_raw_data: int
    pointer_to_raw_data: int


class _RvaMap:
    """RVA to file offset translation with pefile's section rules.

    Sections may overlap in memory; the first section in table order wins, as
    in pefile.  The owner of every address range is precomputed once, so a
    lookup is a binary search even for files with thousands of sections.
    """

    __slots__ = ("_starts", "_ends", "_owners", "_spans", "_header_limit", "_file_size")

    def __init__(self, sections: Sequence[Section], section_alignment: int, file_alignment: int,
                 size_of_headers: int, file_size: int) -> None:
        self._file_size = file_size
        self._header_limit = min(size_of_headers, file_size)
        spans: List[Tuple[int, int, int, int]] = []
        for position, section in enumerate(sections):
            alignment = section_alignment if section_alignment >= 0x1000 else file_alignment
            start = section.virtual_address
            if alignment and start % alignment:
                start -= start % alignment
            pointer = section.pointer_to_raw_data & ~0x1FF
            if section_alignment < 0x1000 and section.pointer_to_raw_data == section.virtual_address:
                pointer = section.virtual_address
            if file_size - pointer < section.size_of_raw_data:
                extent = section.virtual_size
            else:
                extent = max(section.size_of_raw_data, section.virtual_size)
            if position + 1 < len(sections):
                following = sections[position + 1].virtual_address
                if following > section.virtual_address and start + extent > following:
                    extent = max(0, following - start)
            spans.append((start, start + extent, pointer, section.size_of_raw_data))
        self._spans = tuple(spans)
        self._starts, self._ends, self._owners = self._paint(self._spans)

    @staticmethod
    def _paint(spans: Sequence[Tuple[int, int, int, int]]) -> Tuple[Tuple[int, ...], Tuple[int, ...], Tuple[int, ...]]:
        """Split the address space into intervals owned by the lowest-index covering span."""
        points = sorted({span[0] for span in spans if span[1] > span[0]} | {span[1] for span in spans if span[1] > span[0]})
        if not points:
            return (), (), ()
        opening: dict = {}
        for index, (start, end, _, _) in enumerate(spans):
            if end > start:
                opening.setdefault(start, []).append(index)
        active: List[int] = []
        starts: List[int] = []
        ends: List[int] = []
        owners: List[int] = []
        for left, right in zip(points, points[1:]):
            for index in opening.get(left, ()):
                heapq.heappush(active, index)
            while active and spans[active[0]][1] <= left:
                heapq.heappop(active)
            if not active:
                continue
            owner = active[0]
            if owners and owners[-1] == owner and ends[-1] == left:
                ends[-1] = right
            else:
                starts.append(left)
                ends.append(right)
                owners.append(owner)
        return tuple(starts), tuple(ends), tuple(owners)

    def raw_range(self, index: int) -> Tuple[int, int]:
        """``[start, end)`` of the file data the loader maps for section ``index`` (clamped to the file)."""
        _, _, pointer, raw_size = self._spans[index]
        start = min(pointer, self._file_size)
        return start, max(start, min(pointer + raw_size, self._file_size))

    def section_index(self, rva: int) -> Optional[int]:
        position = bisect.bisect_right(self._starts, rva) - 1
        if position >= 0 and rva < self._ends[position]:
            return self._owners[position]
        return None

    def offset(self, rva: int) -> Optional[int]:
        if rva < 0:
            return None
        index = self.section_index(rva)
        if index is not None:
            start, _, pointer, raw_size = self._spans[index]
            delta = rva - start
            if delta >= raw_size:
                return None  # zero-filled part of the section: no file data
            result = pointer + delta
            return result if result < self._file_size else None
        if rva < self._header_limit:
            return rva
        return None


@dataclass(frozen=True)
class PEInfo:
    """Everything :func:`parse_pe` extracts from one PE file."""

    file_size: int
    e_lfanew: int
    file_header: FileHeader
    optional_header: OptionalHeader
    data_directories: Tuple[DataDirectory, ...]
    sections: Tuple[Section, ...]
    imports: Tuple[ImportedDll, ...] = ()
    delay_imports: Tuple[ImportedDll, ...] = ()
    exports: Optional[ExportDirectory] = None
    resources: Optional[ResourceTree] = None
    clr: Optional[ClrHeader] = None
    load_config: Optional[LoadConfig] = None
    debug_entries: Tuple[DebugEntry, ...] = ()
    pdb_path: str = ""
    entry_bytes: bytes = b""
    overlay_offset: Optional[int] = None
    symbol_table: Optional[Tuple[int, int]] = None
    warnings: Tuple[str, ...] = ()
    #: True when a cap stopped the import (delay-import) parser early: the counts are then lower bounds.
    imports_truncated: bool = False
    delay_imports_truncated: bool = False
    #: The entries of ``warnings`` that say a parser cap was reached (a plugin limit, not damage to the file).
    limits: Tuple[str, ...] = ()
    _rva_map: Any = field(init=False, repr=False, compare=False, default=None)

    def __post_init__(self) -> None:
        header = self.optional_header
        object.__setattr__(self, "_rva_map", _RvaMap(
            self.sections, header.section_alignment, header.file_alignment, header.size_of_headers, self.file_size
        ))

    # -- identity -----------------------------------------------------------

    @property
    def is_pe32_plus(self) -> bool:
        return self.optional_header.is_pe32_plus

    @property
    def pointer_size(self) -> int:
        return 8 if self.is_pe32_plus else 4

    @property
    def is_dll(self) -> bool:
        return bool(self.file_header.characteristics & IMAGE_FILE_DLL)

    @property
    def image_base(self) -> int:
        return self.optional_header.image_base

    @property
    def entry_point(self) -> int:
        """Entry point RVA (``AddressOfEntryPoint``)."""
        return self.optional_header.address_of_entry_point

    @property
    def timestamp(self) -> int:
        return self.file_header.time_date_stamp

    @property
    def machine_name(self) -> str:
        return machine_name(self.file_header.machine)

    @property
    def subsystem_name(self) -> str:
        return subsystem_name(self.optional_header.subsystem)

    @property
    def is_dotnet(self) -> bool:
        """True when the image has a valid CLR runtime header (a managed .NET assembly).

        A COM descriptor directory alone is not enough: the header must be at
        least 72 bytes and point at metadata with the ``BSJB`` signature.
        """
        return self.clr is not None and self.clr.valid

    @property
    def has_clr_directory(self) -> bool:
        """True when data directory 14 (the COM descriptor) is set, valid or not."""
        return self.directory(DIR_COM_DESCRIPTOR).present

    @property
    def is_reproducible_build(self) -> bool:
        """True when the debug directory has an ``IMAGE_DEBUG_TYPE_REPRO`` entry (timestamps are hashes)."""
        return any(entry.type == DEBUG_TYPE_REPRO for entry in self.debug_entries)

    # -- directories ----------------------------------------------------------

    def directory(self, index: int) -> DataDirectory:
        """Data directory ``index`` (all zero when the file declares fewer directories)."""
        if 0 <= index < len(self.data_directories):
            return self.data_directories[index]
        return DataDirectory(index, 0, 0)

    @property
    def certificate(self) -> Optional[Tuple[int, int]]:
        """``(file offset, size)`` of the Authenticode certificate table, if declared."""
        security = self.directory(DIR_SECURITY)
        if security.rva and security.size:
            return security.rva, security.size
        return None

    # -- address translation --------------------------------------------------

    def rva_to_offset(self, rva: int) -> Optional[int]:
        """File offset of ``rva``, or None when no file byte backs it."""
        return self._rva_map.offset(rva)

    def section_for_rva(self, rva: int) -> Optional[Section]:
        index = self._rva_map.section_index(rva) if rva >= 0 else None
        return None if index is None else self.sections[index]

    @property
    def entry_section(self) -> Optional[Section]:
        return self.section_for_rva(self.entry_point)

    def section_raw_range(self, section: Section) -> Tuple[int, int]:
        """``[start, end)`` of the file data the loader maps for ``section``.

        Raw pointers are rounded down to 512 bytes as the loader and pefile do,
        and the range is clamped to the file.
        """
        return self._rva_map.raw_range(section.index) if section.index < len(self.sections) else (0, 0)

    def va_to_rva(self, va: int) -> Optional[int]:
        """RVA of virtual address ``va`` (None when it lies outside the image)."""
        rva = va - self.image_base
        return rva if 0 <= rva < max(self.optional_header.size_of_image, 1) else None

    # -- imports and overlay --------------------------------------------------

    @property
    def import_count(self) -> int:
        """Number of imported functions over all DLLs (the import directory only)."""
        return sum(len(dll.functions) for dll in self.imports)

    @property
    def delay_import_count(self) -> int:
        return sum(len(dll.functions) for dll in self.delay_imports)

    @property
    def all_imports(self) -> Tuple[ImportedDll, ...]:
        """Imports and delay-load imports together."""
        return self.imports + self.delay_imports

    def import_tuples(self) -> List[Tuple[str, Union[str, int]]]:
        """``(dll, function name or ordinal)`` pairs in table order, as :func:`compute_imphash` takes them."""
        pairs: List[Tuple[str, Union[str, int]]] = []
        for dll in self.imports:
            for function in dll.functions:
                if function.name is not None:
                    pairs.append((dll.name, function.name))
                else:
                    pairs.append((dll.name, function.ordinal if function.ordinal is not None else 0))
        return pairs

    def imports_from(self, dll_name: str) -> Tuple[ImportedFunction, ...]:
        """Functions imported from ``dll_name`` (case-insensitive, all descriptors merged)."""
        wanted = dll_name.lower()
        found: List[ImportedFunction] = []
        for dll in self.imports:
            if dll.name.lower() == wanted:
                found.extend(dll.functions)
        return tuple(found)

    @property
    def overlay_size(self) -> int:
        return self.file_size - self.overlay_offset if self.overlay_offset is not None else 0


# ---------------------------------------------------------------------------
# parsing
# ---------------------------------------------------------------------------

class _Warnings:
    """Collects parser warnings up to :data:`MAX_WARNINGS`."""

    def __init__(self) -> None:
        self.items: List[str] = []
        self.dropped = 0
        #: The warnings that say a parser cap was reached (plugin limits, not damage).
        self.limits: List[str] = []

    def add(self, message: str) -> None:
        if len(self.items) < MAX_WARNINGS:
            self.items.append(message)
        else:
            self.dropped += 1

    def limit(self, message: str) -> None:
        """Add ``message``, a notice that a parser cap was reached, and remember it as one.

        The notice is remembered even when the warning list is full (it is then
        not counted as a suppressed warning), so a cap is never lost or
        reported as damage behind earlier warnings.
        """
        if len(self.items) < MAX_WARNINGS:
            self.items.append(message)
        if message not in self.limits:
            self.limits.append(message)

    def result(self) -> Tuple[str, ...]:
        if self.dropped:
            return tuple(self.items) + (f"{self.dropped} further warning(s) suppressed",)
        return tuple(self.items)


def _read_struct(reader: ByteReader, layout: struct.Struct, offset: int) -> Tuple[Tuple[int, ...], bool]:
    """Unpack ``layout`` at ``offset``; missing trailing bytes read as zero (second value False then)."""
    raw = reader.read_upto(offset, layout.size)
    complete = len(raw) == layout.size
    if not complete:
        raw = raw + b"\x00" * (layout.size - len(raw))
    return layout.unpack(raw), complete


def _parse_optional_header(reader: ByteReader, offset: int, warnings: _Warnings) -> OptionalHeader:
    magic = reader.u16(offset)
    if magic == PE32_MAGIC:
        values, complete = _read_struct(reader, _OPTIONAL32, offset)
        fields = list(values)
    elif magic == PE32_PLUS_MAGIC:
        values, complete = _read_struct(reader, _OPTIONAL64, offset)
        fields = list(values)
        fields.insert(8, 0)  # PE32+ has no BaseOfData
    else:
        raise ParseError(f"unsupported optional header magic {magic:#06x}")
    if not complete:
        warnings.add("optional header is cut off by the end of the file; missing fields read as zero")
    return OptionalHeader(*fields)


def _long_section_name(reader: ByteReader, file_header: FileHeader, short: str) -> Optional[str]:
    """Resolve a ``/<offset>`` section name through the COFF string table (MinGW debug sections)."""
    digits = short[1:]
    if not short.startswith("/") or not digits or not digits.isdigit() or not digits.isascii():
        return None
    if file_header.pointer_to_symbol_table == 0 or len(digits) > 7:
        return None
    table = file_header.pointer_to_symbol_table + file_header.number_of_symbols * _COFF_SYMBOL_SIZE
    if not reader.contains(table, 4):
        return None
    table_size = reader.u32(table)
    position = int(digits)
    if position < 4 or position >= table_size or not reader.contains(table + position, 1):
        return None
    text, terminated = reader.cstring_upto(table + position, MAX_LONG_SECTION_NAME)
    if not terminated or not text:
        return None
    return text.decode("utf-8", "replace")


def _parse_sections(reader: ByteReader, offset: int, file_header: FileHeader, warnings: _Warnings) -> Tuple[Section, ...]:
    count = file_header.number_of_sections
    if count > MAX_SECTIONS:
        warnings.add(f"{count} sections declared; only the first {MAX_SECTIONS} are read")
        count = MAX_SECTIONS
    sections: List[Section] = []
    for index in range(count):
        position = offset + index * _SECTION.size
        if not reader.contains(position, _SECTION.size):
            warnings.add(f"section table is cut off by the end of the file after {index} of {count} entries")
            break
        raw_name, vsize, vaddr, raw_size, raw_pointer, _, _, _, _, characteristics = _SECTION.unpack_from(
            reader.view, position
        )
        short = raw_name.rstrip(b"\x00").decode("latin-1")
        name = _long_section_name(reader, file_header, short) or short
        sections.append(Section(index, name, bytes(raw_name), vsize, vaddr, raw_size, raw_pointer, characteristics))
    return tuple(sections)


def _parse_directories(reader: ByteReader, offset: int, header: OptionalHeader, warnings: _Warnings) -> Tuple[DataDirectory, ...]:
    count = header.number_of_rva_and_sizes
    if count > 16:
        warnings.add(f"NumberOfRvaAndSizes is {count}; only 16 data directories exist")
        count = 16
    directories: List[DataDirectory] = []
    for index in range(count):
        position = offset + index * _DATA_DIRECTORY.size
        if not reader.contains(position, _DATA_DIRECTORY.size):
            warnings.add(f"data directories are cut off by the end of the file after {index} entries")
            break
        rva, size = _DATA_DIRECTORY.unpack_from(reader.view, position)
        directories.append(DataDirectory(index, rva, size))
    return tuple(directories)


def _imports_cap_notice() -> str:
    """The warning given when :data:`MAX_IMPORTED_FUNCTIONS` cuts the import list short."""
    return f"more than {MAX_IMPORTED_FUNCTIONS} imported functions; the rest are ignored"


class _ImportParser:
    def __init__(self, reader: ByteReader, rva_map: _RvaMap, is64: bool, warnings: _Warnings) -> None:
        self.reader = reader
        self.rva_map = rva_map
        self.is64 = is64
        self.warnings = warnings
        self.total = 0
        #: Set when MAX_IMPORTED_FUNCTIONS or MAX_IMPORT_DESCRIPTORS stopped the parser (counts are lower bounds).
        self.truncated = False

    def name_at(self, rva: int) -> Optional[str]:
        offset = self.rva_map.offset(rva) if rva else None
        if offset is None:
            return None
        text, terminated = self.reader.cstring_upto(offset, MAX_NAME_LENGTH)
        if not terminated:
            self.warnings.add(f"name at RVA {rva:#x} is not terminated within {MAX_NAME_LENGTH} bytes")
        return text.decode("latin-1")

    def thunks(self, rva: int, adjust: int = 0) -> Tuple[List[ImportedFunction], Optional[str]]:
        """Functions of the thunk table at ``rva``; ``adjust`` is subtracted from hint/name addresses (VAs)."""
        size = 8 if self.is64 else 4
        ordinal_flag = 1 << (63 if self.is64 else 31)
        functions: List[ImportedFunction] = []
        index = 0
        while True:
            position = rva + index * size
            offset = self.rva_map.offset(position)
            if self.total + len(functions) >= MAX_IMPORTED_FUNCTIONS:
                # a table that ends exactly at the cap is complete: only a further entry is cut off
                if offset is not None and self.reader.contains(offset, size) \
                        and not (self.reader.u64(offset) if self.is64 else self.reader.u32(offset)):
                    return functions, None
                self.truncated = True
                return functions, _imports_cap_notice()
            if offset is None or not self.reader.contains(offset, size):
                return functions, f"thunk at RVA {position:#x} is not backed by file data"
            value = self.reader.u64(offset) if self.is64 else self.reader.u32(offset)
            if value == 0:
                return functions, None
            if value & ordinal_flag:
                functions.append(ImportedFunction(None, value & 0xFFFF, None))
            else:
                if adjust:
                    value -= adjust
                if not 0 <= value <= 0x7FFFFFFF:
                    return functions, f"thunk value {value:#x} at RVA {position:#x} is neither an ordinal nor an RVA"
                hint_offset = self.rva_map.offset(value)
                name_offset = self.rva_map.offset(value + 2)
                if hint_offset is None or name_offset is None or not self.reader.contains(hint_offset, 2):
                    return functions, f"hint/name entry at RVA {value:#x} is not backed by file data"
                hint = self.reader.u16(hint_offset)
                text, terminated = self.reader.cstring_upto(name_offset, MAX_NAME_LENGTH)
                if not terminated:
                    self.warnings.add(f"import name at RVA {value + 2:#x} is not terminated within {MAX_NAME_LENGTH} bytes")
                functions.append(ImportedFunction(text.decode("latin-1"), None, hint))
            index += 1

    def _more_descriptors(self, rva: int, size: int) -> None:
        """At the function cap after a whole DLL: mark the imports truncated when another descriptor follows."""
        if self.truncated:
            return  # the cap notice was given while the DLL was read
        offset = self.rva_map.offset(rva)
        if offset is not None and self.reader.contains(offset, size) and any(self.reader.read_upto(offset, size)):
            self.truncated = True
            self.warnings.limit(_imports_cap_notice())

    def parse(self, directory: DataDirectory) -> Tuple[ImportedDll, ...]:
        if not directory.rva:
            return ()
        dlls: List[ImportedDll] = []
        failures = 0
        for index in range(MAX_IMPORT_DESCRIPTORS):
            rva = directory.rva + index * _IMPORT_DESCRIPTOR.size
            offset = self.rva_map.offset(rva)
            if offset is None or not self.reader.contains(offset, _IMPORT_DESCRIPTOR.size):
                self.warnings.add(f"import descriptor {index} at RVA {rva:#x} is not backed by file data")
                break
            descriptor = _IMPORT_DESCRIPTOR.unpack_from(self.reader.view, offset)
            if not any(descriptor):
                break  # an all-zero descriptor ends the table (as in pefile)
            original_first_thunk, _, _, name_rva, first_thunk = descriptor
            name = self.name_at(name_rva)
            functions: List[ImportedFunction] = []
            problem: Optional[str] = None
            if name is None:
                problem = f"DLL name at RVA {name_rva:#x} is not backed by file data"
            else:
                for table in (original_first_thunk, first_thunk):
                    if table:
                        functions, problem = self.thunks(table)
                        if functions:
                            break
                if not functions and problem is None:
                    problem = "no imported functions"
            if problem is not None:
                (self.warnings.limit if problem == _imports_cap_notice() else self.warnings.add)(
                    f"import descriptor {index} ({name if name is not None else '?'}): {problem}")
            if not functions or name is None:
                failures += 1
                if failures > MAX_IMPORT_FAILURES:
                    self.warnings.add("too many damaged import descriptors; the rest of the import directory is ignored")
                    break
                continue
            dlls.append(ImportedDll(name, tuple(functions)))
            self.total += len(functions)
            if self.total >= MAX_IMPORTED_FUNCTIONS:
                self._more_descriptors(rva + _IMPORT_DESCRIPTOR.size, _IMPORT_DESCRIPTOR.size)
                break
        else:
            self.truncated = True
            self.warnings.limit(f"only the first {MAX_IMPORT_DESCRIPTORS} import descriptors are read")
        return tuple(dlls)

    def parse_delay(self, directory: DataDirectory, image_base: int) -> Tuple[ImportedDll, ...]:
        """Delay-load descriptors (``IMAGE_DELAYLOAD_DESCRIPTOR``), RVA based or the legacy VA based form."""
        if not directory.rva:
            return ()
        dlls: List[ImportedDll] = []
        failures = 0
        for index in range(MAX_IMPORT_DESCRIPTORS):
            rva = directory.rva + index * _DELAY_DESCRIPTOR.size
            offset = self.rva_map.offset(rva)
            if offset is None or not self.reader.contains(offset, _DELAY_DESCRIPTOR.size):
                self.warnings.add(f"delay-import descriptor {index} at RVA {rva:#x} is not backed by file data")
                break
            descriptor = _DELAY_DESCRIPTOR.unpack_from(self.reader.view, offset)
            if not any(descriptor):
                break
            attributes, name_rva, _, _, names_rva = descriptor[:5]
            adjust = 0 if attributes & 1 else image_base  # bit 0 clear: the old form stores VAs
            name = self.name_at(name_rva - adjust) if name_rva >= adjust else None
            functions: List[ImportedFunction] = []
            problem: Optional[str] = None
            if name is None:
                problem = f"DLL name at {name_rva:#x} is not backed by file data"
            elif not names_rva or names_rva < adjust:
                problem = "no import name table"
            else:
                functions, problem = self.thunks(names_rva - adjust, adjust)
                if not functions and problem is None:
                    problem = "no imported functions"
            if problem is not None:
                (self.warnings.limit if problem == _imports_cap_notice() else self.warnings.add)(
                    f"delay-import descriptor {index} ({name if name is not None else '?'}): {problem}")
            if not functions or name is None:
                failures += 1
                if failures > MAX_IMPORT_FAILURES:
                    self.warnings.add("too many damaged delay-import descriptors; the rest are ignored")
                    break
                continue
            dlls.append(ImportedDll(name, tuple(functions)))
            self.total += len(functions)
            if self.total >= MAX_IMPORTED_FUNCTIONS:
                self._more_descriptors(rva + _DELAY_DESCRIPTOR.size, _DELAY_DESCRIPTOR.size)
                break
        else:
            self.truncated = True
            self.warnings.limit(f"only the first {MAX_IMPORT_DESCRIPTORS} delay-import descriptors are read")
        return tuple(dlls)


def _parse_debug(reader: ByteReader, rva_map: _RvaMap, directory: DataDirectory,
                 warnings: _Warnings) -> Tuple[Tuple[DebugEntry, ...], str]:
    if not directory.rva or not directory.size:
        return (), ""
    count = directory.size // _DEBUG_ENTRY.size
    if count > MAX_DEBUG_ENTRIES:
        warnings.add(f"debug directory declares {count} entries; only the first {MAX_DEBUG_ENTRIES} are read")
        count = MAX_DEBUG_ENTRIES
    entries: List[DebugEntry] = []
    for index in range(count):
        rva = directory.rva + index * _DEBUG_ENTRY.size
        offset = rva_map.offset(rva)
        if offset is None or not reader.contains(offset, _DEBUG_ENTRY.size):
            warnings.add(f"debug directory entry {index} at RVA {rva:#x} is not backed by file data")
            break
        _, stamp, _, _, kind, size, address, pointer = _DEBUG_ENTRY.unpack_from(reader.view, offset)
        entries.append(DebugEntry(kind, stamp, size, address, pointer))
    pdb = ""
    for entry in entries:
        if entry.type != DEBUG_TYPE_CODEVIEW:
            continue
        pdb = _codeview_path(reader, rva_map, entry)
        if pdb:
            break
    return tuple(entries), pdb


def _codeview_path(reader: ByteReader, rva_map: _RvaMap, entry: DebugEntry) -> str:
    offset: Optional[int] = entry.pointer_to_raw_data
    if not offset or not reader.contains(offset, 4):
        offset = rva_map.offset(entry.address_of_raw_data) if entry.address_of_raw_data else None
    if offset is None or not reader.contains(offset, 4):
        return ""
    signature = reader.bytes_at(offset, 4)
    if signature == b"RSDS":
        start = offset + 24
    elif signature == b"NB10":
        start = offset + 16
    else:
        return ""
    if not reader.contains(start, 1):
        return ""
    text, _ = reader.cstring_upto(start, MAX_PDB_PATH)
    return text.decode("utf-8", "replace")


def _symbol_table(reader: ByteReader, file_header: FileHeader) -> Optional[Tuple[int, int]]:
    """``(offset, size)`` of the COFF symbol and string tables that GNU ld and Go keep in images."""
    start = file_header.pointer_to_symbol_table
    if not start or start >= len(reader):
        return None
    size = file_header.number_of_symbols * _COFF_SYMBOL_SIZE
    strings = start + size
    if reader.contains(strings, 4):
        size += max(4, reader.u32(strings))
    return start, max(0, min(size, len(reader) - start))


def _overlay_offset(sections: Sequence[Section], header_end: int, file_size: int,
                    extents: Sequence[Tuple[int, int]] = ()) -> Optional[int]:
    """First file offset not claimed by the headers, a section's raw data or a data directory.

    As in pefile, sections and directories whose data would run past the end
    of the file are ignored, and the certificate table (a file offset that
    is not part of the image) does not count.
    """
    end = min(header_end, file_size)
    for section in sections:
        last = section.pointer_to_raw_data + section.size_of_raw_data
        if section.size_of_raw_data == 0 or last > file_size:
            continue
        end = max(end, last)
    for offset, size in extents:
        if offset + size <= file_size:
            end = max(end, offset + size)
    return end if end < file_size else None


def parse_pe(data: Buffer) -> PEInfo:
    """Parse the PE headers and tables of ``data`` (a whole file).

    Raises :class:`ParseError` when ``data`` is not a PE image at all; damage
    in individual tables is reported through :attr:`PEInfo.warnings` instead.
    """
    reader = ByteReader(data)
    warnings = _Warnings()
    if len(reader) < 0x40:
        raise ParseError("file is smaller than a DOS header (64 bytes)")
    if reader.bytes_at(0, 2) != b"MZ":
        raise ParseError("missing MZ signature")
    e_lfanew = reader.u32(0x3C)
    if not reader.contains(e_lfanew, 4 + _COFF.size):
        raise ParseError(f"PE header offset {e_lfanew:#x} is outside the file")
    if reader.bytes_at(e_lfanew, 4) != b"PE\x00\x00":
        raise ParseError(f"missing PE signature at offset {e_lfanew:#x}")
    file_header = FileHeader(*_COFF.unpack_from(reader.view, e_lfanew + 4))
    optional_offset = e_lfanew + 4 + _COFF.size
    if file_header.size_of_optional_header < 2 or not reader.contains(optional_offset, 2):
        raise ParseError("the file has no optional header")
    optional_header = _parse_optional_header(reader, optional_offset, warnings)
    fixed_size = _OPTIONAL64.size if optional_header.is_pe32_plus else _OPTIONAL32.size
    directories = _parse_directories(reader, optional_offset + fixed_size, optional_header, warnings)
    if file_header.size_of_optional_header < fixed_size + 8 * len(directories):
        warnings.add(
            f"SizeOfOptionalHeader ({file_header.size_of_optional_header}) is smaller than the optional header "
            f"and data directories ({fixed_size + 8 * len(directories)} bytes)"
        )
    section_table = optional_offset + file_header.size_of_optional_header
    sections = _parse_sections(reader, section_table, file_header, warnings)
    rva_map = _RvaMap(
        sections, optional_header.section_alignment, optional_header.file_alignment,
        optional_header.size_of_headers, len(reader),
    )
    directory = {item.index: item for item in directories}
    empty = DataDirectory(0, 0, 0)

    def present(index: int) -> Optional[DataDirectory]:
        item = directory.get(index)
        return item if item is not None and item.rva else None

    import_parser = _ImportParser(reader, rva_map, optional_header.is_pe32_plus, warnings)
    imports = import_parser.parse(directory.get(DIR_IMPORT, empty))
    delay_parser = _ImportParser(reader, rva_map, optional_header.is_pe32_plus, warnings)
    delay_imports = delay_parser.parse_delay(directory.get(DIR_DELAY_IMPORT, empty), optional_header.image_base)
    debug_entries, pdb_path = _parse_debug(reader, rva_map, directory.get(DIR_DEBUG, empty), warnings)
    found = present(DIR_EXPORT)
    exports = parse_export_directory(reader, rva_map.offset, found.rva, found.size) if found else None
    found = present(DIR_RESOURCE)
    resources = parse_resources(reader, rva_map.offset, found.rva, found.size) if found else None
    found = present(DIR_COM_DESCRIPTOR)
    clr = parse_clr_header(reader, rva_map.offset, found.rva, found.size) if found else None
    found = present(DIR_LOAD_CONFIG)
    load_config = parse_load_config(reader, rva_map.offset, found.rva, found.size,
                                    optional_header.is_pe32_plus) if found else None
    entry_offset = rva_map.offset(optional_header.address_of_entry_point)
    entry_bytes = reader.read_upto(entry_offset, ENTRY_BYTES) if entry_offset is not None else b""
    header_end = max(optional_header.size_of_headers, section_table + _SECTION.size * len(sections))
    extents = []
    for item in directories:
        if item.index != DIR_SECURITY and item.rva and item.size:
            offset = rva_map.offset(item.rva)
            if offset is not None:
                extents.append((offset, item.size))
    return PEInfo(
        file_size=len(reader),
        e_lfanew=e_lfanew,
        file_header=file_header,
        optional_header=optional_header,
        data_directories=directories,
        sections=sections,
        imports=imports,
        delay_imports=delay_imports,
        exports=exports,
        resources=resources,
        clr=clr,
        load_config=load_config,
        debug_entries=debug_entries,
        pdb_path=pdb_path,
        entry_bytes=entry_bytes,
        overlay_offset=_overlay_offset(sections, header_end, len(reader), extents),
        symbol_table=_symbol_table(reader, file_header),
        warnings=warnings.result(),
        imports_truncated=import_parser.truncated,
        delay_imports_truncated=delay_parser.truncated,
        limits=tuple(warnings.limits),
    )
