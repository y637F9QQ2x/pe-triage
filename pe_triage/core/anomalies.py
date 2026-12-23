"""Structural and statistical anomaly checks and the 0-100 anomaly score.

Every check returns zero or more :class:`Anomaly` records with a stable
``name`` (for filtering), a ``severity`` (``info``, ``low``, ``medium`` or
``high``) and a human-readable ``detail``.

:func:`anomaly_score` counts every check once, at its highest severity
weight (info 0, low 5, medium 15, high 30); each further finding of the same
check adds a quarter of its own weight, up to half the check's weight again.
The sum is capped at 100.  So one heuristic that fires once per section
cannot saturate the score, while independent signals still add up.  The
score ranks files for manual review; it is not a malware verdict.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .certificate import WIN_CERT_TYPE_PKCS_SIGNED_DATA, parse_certificates
from .checksum import checksum_field_offset, compute_pe_checksum
from .entropy import entropy_of_counts, histogram, range_entropies, span_entropies
from .entry import EntryChain, follow_entry
from .errors import ParseError
from .loadconfig import GUARD_CF_INSTRUMENTED, XP_COMPATIBLE_SIZE
from .overlay import MAX_MEDIA_CHECK_WORK, MediaChecks, OverlayInfo, classify_overlay, media_format, resource_holds_pe
from .pe_parser import (
    DIR_ARCHITECTURE,
    DIR_BASERELOC,
    DIR_BOUND_IMPORT,
    DIR_GLOBALPTR,
    DIR_IAT,
    DIR_IMPORT,
    DIR_RESERVED,
    DIR_SECURITY,
    DLLCHAR_DYNAMIC_BASE,
    DLLCHAR_FORCE_INTEGRITY,
    DLLCHAR_GUARD_CF,
    DLLCHAR_NO_SEH,
    DLLCHAR_NX_COMPAT,
    IMAGE_FILE_EXECUTABLE_IMAGE,
    IMAGE_FILE_RELOCS_STRIPPED,
    PE32_MAGIC,
    SCN_CNT_CODE,
    SCN_CNT_INITIALIZED_DATA,
    PEInfo,
    Section,
)
from .reader import Buffer, ByteReader
from .resources import RT_MANIFEST, RT_RCDATA, RT_VERSION, manifest_execution_level, parse_version_info
from .rich_header import RichHeader, parse_rich_header
from .timefmt import format_date, format_timestamp
from .tls import TlsDirectory, parse_tls_directory
from .toolsets import toolset_release_date

__all__ = [
    "SEVERITY_INFO",
    "SEVERITY_LOW",
    "SEVERITY_MEDIUM",
    "SEVERITY_HIGH",
    "SEVERITIES",
    "SEVERITY_WEIGHTS",
    "DEFAULT_ENTROPY_THRESHOLD",
    "FEW_IMPORTS",
    "SCORE_FORMULA",
    "Anomaly",
    "OverlayBreakdown",
    "overlay_breakdown",
    "score_anomalies",
    "anomaly_score",
]

SEVERITY_INFO = "info"
SEVERITY_LOW = "low"
SEVERITY_MEDIUM = "medium"
SEVERITY_HIGH = "high"
SEVERITIES: Tuple[str, ...] = (SEVERITY_INFO, SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH)
SEVERITY_WEIGHTS: Mapping[str, int] = MappingProxyType({
    SEVERITY_INFO: 0, SEVERITY_LOW: 5, SEVERITY_MEDIUM: 15, SEVERITY_HIGH: 30,
})
_RANK: Mapping[str, int] = MappingProxyType({name: index for index, name in enumerate(SEVERITIES)})
#: One-line description of the score, shown under the anomaly table.
SCORE_FORMULA = ("each check counts once at its highest severity (info 0, low 5, medium 15, high 30); every "
                 "repeat of a check adds a quarter of its weight, up to half the check's weight again; the sum "
                 "is capped at 100")

#: Entropy (bits per byte) from which data counts as compressed or encrypted.
DEFAULT_ENTROPY_THRESHOLD = 7.2
#: Fewer imported functions than this, together with high entropy, suggests packing.
FEW_IMPORTS = 10
#: LoadLibrary/GetProcAddress with fewer imported functions than this suggests run-time import resolution.
DYNAMIC_IMPORT_LIMIT = 20
#: Windows XP and earlier refuse images with more sections.
MAX_NORMAL_SECTIONS = 96
#: 1993-01-01 00:00:00 UTC; the PE format did not exist before.
PE_EPOCH = 725846400
#: Timestamps up to this far in the future are tolerated (clock skew).
FUTURE_GRACE = 86400
#: Timestamps up to this long before a toolset's release are tolerated (previews).
TOOLSET_GRACE = 120 * 86400
#: Overlays at least this large with high entropy rate "medium".
LARGE_OVERLAY = 4096
#: Resources at least this large are checked for high entropy.
LARGE_RESOURCE = 4096
#: Parser warnings reported individually; the rest are summarised.
MAX_WARNING_ANOMALIES = 10
#: Findings kept per check name (files with thousands of sections); the rest are summarised.
MAX_PER_CHECK = 16
#: Longest detail text.
MAX_DETAIL = 2048
_DRIVER_IMPORTS = frozenset({"ntoskrnl.exe", "hal.dll", "ndis.sys", "wdfldr.sys", "fltmgr.sys"})
# .data and .rdata are left out: linkers can legitimately merge code into them (keyboard-layout DLLs do)
_EXECUTION_FORBIDDEN = frozenset({".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".bss", ".tls"})
_CODE_NAMES = frozenset({".text", "code", ".code"})
# sections where Microsoft linkers place import tables next to code (driver INIT and PAGE sections)
_IMPORT_CODE_NAMES = frozenset({".text", "code", ".code", "init", "page"})
_STANDARD_OPTIONAL_SIZES: Mapping[int, int] = MappingProxyType({0x10B: 96, 0x20B: 112})
_MACHINES_32 = frozenset({0x014C, 0x01C0, 0x01C2, 0x01C4})
_MACHINES_64 = frozenset({0x8664, 0xAA64, 0x0200, 0xA641, 0x5064})
_MSVC_RUNTIMES = ("msvcr", "msvcp", "vcruntime")
_HASH_LENGTHS = frozenset({32, 40, 64})
_BOOT_SUBSYSTEMS = frozenset({10, 11, 12, 13, 16})
#: IMAGE_SUBSYSTEM_NATIVE (drivers, the kernel, the HAL and native applications).
_NATIVE_SUBSYSTEM = 1
#: IMAGE_SCN_MEM_DISCARDABLE: the section is freed after initialisation (a driver's INIT section).
_SCN_MEM_DISCARDABLE = 0x02000000
#: Appended to findings about a driver's discardable INIT section that is writable and executable.
_DRIVER_INIT_NOTE = ("; it is the discardable INIT section of a driver, which older WDK linkers mark writable and "
                     "executable and the kernel frees after DriverEntry")


@dataclass(frozen=True)
class Anomaly:
    """One finding: stable ``name``, ``severity`` (see :data:`SEVERITIES`) and ``detail``."""

    name: str
    severity: str
    detail: str


def anomaly_score(anomalies: Iterable[Anomaly]) -> int:
    """The 0-100 score of :data:`SCORE_FORMULA`."""
    by_name: Dict[str, List[int]] = {}
    for item in anomalies:
        by_name.setdefault(item.name, []).append(SEVERITY_WEIGHTS.get(item.severity, 0))
    total = 0.0
    for weights in by_name.values():
        weights.sort(reverse=True)
        strongest = weights[0]
        total += min(strongest * 1.5, strongest + sum(weights[1:]) / 4)
    return min(100, int(total))


def _hex(value: int) -> str:
    return f"{value:#x}"


def _label(section: Section) -> str:
    name = section.name if section.name else "(unnamed)"
    return f"#{section.index} {name!r}" if not name.isprintable() else f"#{section.index} {name}"


def _is_driver(pe: PEInfo) -> bool:
    return pe.optional_header.subsystem == 1 or any(dll.name.lower() in _DRIVER_IMPORTS for dll in pe.imports)


def _driver_init(pe: PEInfo, section: Section) -> bool:
    """True for the discardable ``INIT`` section of a driver (older WDK linkers make it writable and executable)."""
    return (_is_driver(pe) and section.short_name.lower() == "init"
            and bool(section.characteristics & _SCN_MEM_DISCARDABLE))


def _extent(section: Section) -> int:
    """Bytes the loader maps for ``section`` (VirtualSize, or SizeOfRawData when VirtualSize is 0)."""
    return section.virtual_size or section.size_of_raw_data


def _power_of_two(value: int) -> bool:
    return value > 0 and value & (value - 1) == 0


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment if alignment > 0 else value


def _resource_only(pe: PEInfo) -> bool:
    return pe.entry_point == 0 and not any(section.executable or section.contains_code for section in pe.sections)


def _looks_like_hash(name: str) -> bool:
    stem = os.path.splitext(name)[0]
    return len(stem) in _HASH_LENGTHS and all(char in "0123456789abcdefABCDEF" for char in stem)


def _stem(name: str) -> str:
    return os.path.splitext(os.path.basename(name.replace("\\", "/")))[0].lower()


@dataclass(frozen=True)
class OverlayBreakdown:
    """What the bytes after the image are.

    ``explained`` names the known structures that lie there (the certificate
    table, the COFF symbol table, debug data, alignment padding), ``pieces``
    are the ``(start, end)`` file ranges no known structure explains and
    ``unexplained`` is their total size (the appended data proper).
    """

    explained: Tuple[str, ...] = ()
    pieces: Tuple[Tuple[int, int], ...] = ()

    @property
    def unexplained(self) -> int:
        return sum(high - low for low, high in self.pieces)


#: Zero bytes after the known overlay structures that count as alignment padding at most.
OVERLAY_PADDING = 8


def overlay_breakdown(pe: PEInfo, data: Buffer, overlay: Optional[OverlayInfo] = None) -> OverlayBreakdown:
    """Split the overlay of ``pe`` into known structures and unexplained data (empty without an overlay)."""
    start = pe.overlay_offset
    if start is None:
        return OverlayBreakdown()
    reader = ByteReader(data)
    size = len(reader)
    info = overlay if overlay is not None else classify_overlay(reader.view, start)
    pieces = [(start, size)]
    explained: List[str] = []
    known: List[Tuple[str, Optional[Tuple[int, int]]]] = [
        ("the certificate table", pe.certificate), ("the COFF symbol table", pe.symbol_table)]
    known += [("debug data", (entry.pointer_to_raw_data, entry.size_of_data)) for entry in pe.debug_entries
              if entry.pointer_to_raw_data >= start and entry.size_of_data]
    for label, region in known:
        if region is None:
            continue
        low, high = region[0], min(size, region[0] + region[1])
        if not any(low < piece_high and high > piece_low for piece_low, piece_high in pieces):
            continue
        if label not in explained:
            explained.append(label)
        pieces = [part for piece_low, piece_high in pieces
                  for part in ((piece_low, min(piece_high, low)), (max(piece_low, high), piece_high))
                  if part[1] > part[0]]
    if info.kind == "debug" and pieces and pieces[0][0] == start:
        explained.append(info.description)
        pieces = []
    extra = sum(high - low for low, high in pieces)
    if 0 < extra < OVERLAY_PADDING and explained \
            and not b"".join(reader.read_upto(low, high - low) for low, high in pieces).strip(b"\x00"):
        explained.append("alignment padding")  # zeros that align the certificate table to 8 bytes
        pieces = []
    return OverlayBreakdown(tuple(explained), tuple(pieces))


class _Checks:
    def __init__(self, pe: PEInfo, reader: ByteReader, now: int, threshold: float, entropies: Sequence[float],
                 computed_checksum: Optional[int], file_name: str, chain: EntryChain, overlay: OverlayInfo,
                 rich: Optional[RichHeader], poll: Optional[Callable[[], None]] = None,
                 media_checks: Optional[MediaChecks] = None) -> None:
        self.poll = poll
        self.media_checks = media_checks if media_checks is not None else MediaChecks(poll=poll)
        self.pe = pe
        self.reader = reader
        self.now = now
        self.threshold = threshold
        self.entropies = entropies
        self.computed_checksum = computed_checksum
        self.file_name = file_name
        self.chain = chain
        self.overlay_info = overlay
        self.rich_header = rich
        self.found: List[Anomaly] = []

    def add(self, name: str, severity: str, detail: str) -> None:
        if len(detail) > MAX_DETAIL:
            detail = detail[:MAX_DETAIL - 3] + "..."
        self.found.append(Anomaly(name, severity, detail))

    def result(self) -> List[Anomaly]:
        """Findings, most severe first, at most :data:`MAX_PER_CHECK` per check name."""
        kept: List[Anomaly] = []
        seen: dict = {}
        for item in sorted(self.found, key=lambda anomaly: -_RANK.get(anomaly.severity, 0)):
            count = seen.get(item.name, 0) + 1
            seen[item.name] = count
            if count <= MAX_PER_CHECK:
                kept.append(item)
        for name, count in seen.items():
            if count > MAX_PER_CHECK:
                kept.append(Anomaly(name, SEVERITY_INFO, f"{count - MAX_PER_CHECK} more finding(s) of this kind"))
        return kept

    # -- section table ----------------------------------------------------

    def sections(self) -> None:
        pe = self.pe
        header = pe.optional_header
        if not pe.sections:
            self.add("no_sections", SEVERITY_HIGH, "the image has no sections")
        if pe.file_header.number_of_sections > MAX_NORMAL_SECTIONS:
            self.add("many_sections", SEVERITY_MEDIUM,
                     f"{pe.file_header.number_of_sections} sections declared (Windows XP loads at most {MAX_NORMAL_SECTIONS})")
        odd_names: List[str] = []
        unusual_flags: List[str] = []
        image_end = 0
        for section in pe.sections:
            if section.writable and section.executable:
                if _driver_init(pe, section):
                    self.add("wx_section", SEVERITY_LOW,
                             f"section {_label(section)} is writable and executable{_DRIVER_INIT_NOTE}")
                else:
                    self.add("wx_section", SEVERITY_HIGH, f"section {_label(section)} is writable and executable")
            stored = section.raw_name.rstrip(b"\x00")
            if not stored.strip(b" ") or not all(0x20 <= value < 0x7F for value in stored):
                odd_names.append(_label(section))
            lower = section.short_name.lower()
            if lower in _EXECUTION_FORBIDDEN and section.executable and not section.writable:
                unusual_flags.append(f"{_label(section)} is executable")
            if lower in _CODE_NAMES and section.writable and not section.executable:
                unusual_flags.append(f"{_label(section)} is writable")
            raw_end = section.pointer_to_raw_data + section.size_of_raw_data
            if section.size_of_raw_data and raw_end > pe.file_size:
                self.add("section_beyond_file", SEVERITY_MEDIUM,
                         f"raw data of section {_label(section)} ends at {_hex(raw_end)}, "
                         f"beyond the end of the file ({_hex(pe.file_size)})")
            if section.executable and section.size_of_raw_data == 0 and section.virtual_size > 0:
                self.add("executable_without_file_data", SEVERITY_MEDIUM,
                         f"executable section {_label(section)} has no file data "
                         f"({_hex(section.virtual_size)} bytes are filled in at run time)")
            elif section.executable and 0 < section.size_of_raw_data * 10 < section.virtual_size:
                self.add("executable_size_inflated", SEVERITY_LOW,
                         f"executable section {_label(section)} has a virtual size ({_hex(section.virtual_size)}) more "
                         f"than ten times its raw size ({_hex(section.size_of_raw_data)})")
            image_end = max(image_end, section.virtual_address + _extent(section))
        if odd_names:
            self.add("unusual_section_names", SEVERITY_LOW,
                     f"{len(odd_names)} section(s) with blank or unprintable names: {', '.join(odd_names[:8])}")
        if unusual_flags:
            self.add("section_flags_unusual", SEVERITY_MEDIUM,
                     "standard section names with unusual permissions: " + "; ".join(unusual_flags[:8]))
        names = [section.raw_name for section in pe.sections]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            shown = ", ".join(repr(name.rstrip(b"\x00").decode("latin-1")) for name in duplicates[:8])
            self.add("duplicate_section_names", SEVERITY_LOW, f"several sections share a name: {shown}")
        self._overlaps()
        if pe.sections and header.size_of_image < image_end:
            self.add("size_of_image_too_small", SEVERITY_MEDIUM,
                     f"SizeOfImage ({_hex(header.size_of_image)}) ends before the last section ({_hex(image_end)})")
        self._alignment()
        if header.number_of_rva_and_sizes != 16:
            self.add("unusual_directory_count", SEVERITY_LOW,
                     f"NumberOfRvaAndSizes is {header.number_of_rva_and_sizes} (16 is standard)")

    def _overlaps(self) -> None:
        virtual = sorted(
            ((s.virtual_address, s.virtual_address + _extent(s), s.index) for s in self.pe.sections if _extent(s) > 0)
        )
        sections = self.pe.sections
        for (_, end_a, first), (start_b, _, second) in zip(virtual, virtual[1:]):
            if start_b < end_a:
                self.add("sections_overlap_in_memory", SEVERITY_MEDIUM,
                         f"sections {_label(sections[first])} and {_label(sections[second])} overlap in memory")
                break
        raw = sorted(
            (s.pointer_to_raw_data, s.pointer_to_raw_data + s.size_of_raw_data, s.index)
            for s in sections if s.size_of_raw_data > 0
        )
        for (_, end_a, first), (start_b, _, second) in zip(raw, raw[1:]):
            if start_b < end_a:
                self.add("sections_share_file_data", SEVERITY_LOW,
                         f"raw data of sections {_label(sections[first])} and {_label(sections[second])} overlaps in the file")
                break

    def _alignment(self) -> None:
        header = self.pe.optional_header
        file_alignment, section_alignment = header.file_alignment, header.section_alignment
        problems = []
        if not _power_of_two(file_alignment):
            problems.append(f"FileAlignment {_hex(file_alignment)} is not a power of two")
        if not _power_of_two(section_alignment):
            problems.append(f"SectionAlignment {_hex(section_alignment)} is not a power of two")
        if section_alignment < file_alignment:
            problems.append(f"SectionAlignment {_hex(section_alignment)} is smaller than FileAlignment {_hex(file_alignment)}")
        if section_alignment >= 0x1000 and not 0x200 <= file_alignment <= 0x10000:
            problems.append(f"FileAlignment {_hex(file_alignment)} is outside 0x200..0x10000")
        if problems:
            self.add("invalid_alignment", SEVERITY_MEDIUM, "; ".join(problems))

    # -- headers ----------------------------------------------------------

    def headers(self) -> None:
        pe = self.pe
        header = pe.optional_header
        machine = pe.file_header.machine
        if (header.magic == PE32_MAGIC and machine in _MACHINES_64) or \
                (header.magic != PE32_MAGIC and machine in _MACHINES_32):
            self.add("machine_magic_mismatch", SEVERITY_HIGH,
                     f"Machine {pe.machine_name} does not fit the optional header magic {header.magic:#x} "
                     f"({'PE32' if header.magic == PE32_MAGIC else 'PE32+'}); Windows refuses to load the image")
        standard = _STANDARD_OPTIONAL_SIZES.get(header.magic, 96) + 8 * min(16, header.number_of_rva_and_sizes)
        if pe.file_header.size_of_optional_header > standard:
            self.add("optional_header_size_unusual", SEVERITY_MEDIUM,
                     f"SizeOfOptionalHeader is {pe.file_header.size_of_optional_header} ({standard} is standard); "
                     "the section table starts after a gap")
        if not pe.file_header.characteristics & IMAGE_FILE_EXECUTABLE_IMAGE:
            self.add("not_executable_image", SEVERITY_MEDIUM,
                     "IMAGE_FILE_EXECUTABLE_IMAGE is clear; Windows does not load the file as an image")
        self._dos_header()
        self._layout()
        self._image_base()
        if self.rich_header is not None:  # only Microsoft link.exe computes these sums exactly
            self._header_sizes()

    def _dos_header(self) -> None:
        e_lfanew = self.pe.e_lfanew
        first_raw = min((s.pointer_to_raw_data for s in self.pe.sections if s.size_of_raw_data), default=None)
        if e_lfanew < 0x40:
            self.add("pe_header_misplaced", SEVERITY_MEDIUM,
                     f"e_lfanew ({_hex(e_lfanew)}) places the PE header inside the 64-byte DOS header")
        elif first_raw is not None and e_lfanew >= first_raw:
            self.add("pe_header_misplaced", SEVERITY_MEDIUM,
                     f"the PE header at {_hex(e_lfanew)} lies after the start of the section data ({_hex(first_raw)})")
        elif e_lfanew == 0x40:
            self.add("dos_stub_missing", SEVERITY_LOW, "the PE header directly follows the DOS header (no DOS stub)")
        if e_lfanew % 4:
            self.add("e_lfanew_unaligned", SEVERITY_LOW, f"e_lfanew ({_hex(e_lfanew)}) is not a multiple of 4")

    def _layout(self) -> None:
        pe = self.pe
        header = pe.optional_header
        file_alignment, section_alignment = header.file_alignment, header.section_alignment
        table_end = pe.e_lfanew + 24 + pe.file_header.size_of_optional_header + 40 * len(pe.sections)
        if header.size_of_headers < table_end:
            self.add("size_of_headers_too_small", SEVERITY_MEDIUM,
                     f"SizeOfHeaders ({_hex(header.size_of_headers)}) ends before the section table ({_hex(table_end)})")
        valid_file_alignment = _power_of_two(file_alignment)
        valid_section_alignment = _power_of_two(section_alignment)
        if valid_file_alignment and header.size_of_headers % file_alignment:
            self.add("size_of_headers_unaligned", SEVERITY_LOW,
                     f"SizeOfHeaders ({_hex(header.size_of_headers)}) is not a multiple of FileAlignment ({_hex(file_alignment)})")
        if valid_section_alignment and header.size_of_image % section_alignment:
            self.add("size_of_image_unaligned", SEVERITY_LOW,
                     f"SizeOfImage ({_hex(header.size_of_image)}) is not a multiple of SectionAlignment ({_hex(section_alignment)})")
        if valid_file_alignment:
            unaligned = [_label(s) for s in pe.sections if s.size_of_raw_data and s.pointer_to_raw_data % file_alignment]
            if unaligned:
                self.add("raw_pointer_unaligned", SEVERITY_LOW,
                         f"PointerToRawData of {len(unaligned)} section(s) is not a multiple of FileAlignment "
                         f"({_hex(file_alignment)}): {', '.join(unaligned[:8])}")
        if not valid_section_alignment or not pe.sections:
            return
        unaligned = [_label(s) for s in pe.sections if s.virtual_address % section_alignment]
        if unaligned:
            self.add("section_address_unaligned", SEVERITY_MEDIUM,
                     f"VirtualAddress of {len(unaligned)} section(s) is not a multiple of SectionAlignment "
                     f"({_hex(section_alignment)}): {', '.join(unaligned[:8])}")
        if section_alignment < 0x1000:
            return  # low-alignment images map file offsets one to one
        headers_end = _align(header.size_of_headers, section_alignment)
        first = min(pe.sections, key=lambda item: item.virtual_address)
        if first.virtual_address < header.size_of_headers:
            self.add("section_overlaps_headers", SEVERITY_MEDIUM,
                     f"section {_label(first)} starts at {_hex(first.virtual_address)}, inside the headers "
                     f"(SizeOfHeaders {_hex(header.size_of_headers)})")
        gaps = []
        previous_end = headers_end
        for section in sorted(pe.sections, key=lambda item: item.virtual_address):
            if section.virtual_address > previous_end:
                gaps.append(f"{_hex(previous_end)}-{_hex(section.virtual_address)} before {_label(section)}")
            previous_end = max(previous_end, _align(section.virtual_address + _extent(section), section_alignment))
        if gaps:
            self.add("section_gap", SEVERITY_LOW, "unmapped gaps between the sections: " + "; ".join(gaps[:8]))

    def _image_base(self) -> None:
        pe = self.pe
        base = pe.image_base
        problems = []
        if base == 0:
            problems.append("ImageBase is 0")
        elif base % 0x10000:
            problems.append(f"ImageBase {_hex(base)} is not a multiple of 64 KiB")
        kernel = base >= (0xFFFF800000000000 if pe.is_pe32_plus else 0x80000000)
        if kernel and not _is_driver(pe) and pe.optional_header.subsystem not in _BOOT_SUBSYSTEMS:
            problems.append(f"ImageBase {_hex(base)} lies in kernel address space but the image is not a driver")
        if problems:
            self.add("unusual_image_base", SEVERITY_MEDIUM, "; ".join(problems) + " (the loader relocates the image)")

    def _header_sizes(self) -> None:
        pe = self.pe
        header = pe.optional_header
        code = [s for s in pe.sections if s.contains_code]
        data = [s for s in pe.sections if s.characteristics & SCN_CNT_INITIALIZED_DATA]
        alignment = header.file_alignment if _power_of_two(header.file_alignment) else 0x200
        problems = []

        def plausible(stored: int, sections: Sequence[Section]) -> bool:
            raw = sum(s.size_of_raw_data for s in sections)
            virtual = sum(_align(_extent(s), alignment) for s in sections)
            slack = alignment * (len(sections) + 1)
            return min(raw, virtual) - slack <= stored <= max(raw, virtual) + slack

        if code and not plausible(header.size_of_code, code):
            problems.append(f"SizeOfCode {_hex(header.size_of_code)} does not match the code sections")
        if data and not plausible(header.size_of_initialized_data, data):
            problems.append(f"SizeOfInitializedData {_hex(header.size_of_initialized_data)} does not match "
                            "the initialized-data sections")
        # the kernel and other native images do not keep BaseOfCode in a code section (ntoskrnl.exe), so the
        # sub-check is skipped for them; the size checks still apply
        if code and header.subsystem != _NATIVE_SUBSYSTEM and not any(
                s.virtual_address <= header.base_of_code < s.virtual_address + max(_extent(s), 1) for s in code):
            problems.append(f"BaseOfCode {_hex(header.base_of_code)} lies in no code section")
        if problems:
            self.add("header_sizes_inconsistent", SEVERITY_LOW, "; ".join(problems) + " (typical of packers)")

    # -- data directories --------------------------------------------------

    def directories(self) -> None:
        pe = self.pe
        header = pe.optional_header
        ranges = []
        for directory in pe.data_directories:
            index = directory.index
            if index == DIR_SECURITY:
                continue
            if index in (DIR_ARCHITECTURE, DIR_RESERVED) or (index == DIR_GLOBALPTR and pe.file_header.machine
                                                            in (0x014C, 0x8664, 0xAA64)):
                if directory.rva or directory.size:
                    self.add("reserved_directory_used", SEVERITY_MEDIUM if index == DIR_RESERVED else SEVERITY_LOW,
                             f"the {directory.name} directory is set ({_hex(directory.rva)}, {directory.size} bytes) "
                             "although it must be zero")
                continue
            if directory.rva == 0:
                if directory.size and index != DIR_BOUND_IMPORT:
                    self.add("directory_size_mismatch", SEVERITY_LOW,
                             f"the {directory.name} directory has size {directory.size} but RVA 0")
                continue
            if directory.size == 0:
                self.add("directory_size_mismatch", SEVERITY_LOW,
                         f"the {directory.name} directory at RVA {_hex(directory.rva)} has size 0")
                continue
            end = directory.rva + directory.size
            if end > header.size_of_image:
                self.add("directory_outside_image", SEVERITY_MEDIUM,
                         f"the {directory.name} directory ({_hex(directory.rva)}-{_hex(end)}) extends beyond "
                         f"SizeOfImage ({_hex(header.size_of_image)})")
            elif pe.rva_to_offset(directory.rva) is None:
                self.add("directory_not_in_file", SEVERITY_MEDIUM,
                         f"no file data backs the {directory.name} directory at RVA {_hex(directory.rva)}")
            if directory.rva < header.size_of_headers and index != DIR_BOUND_IMPORT:
                self.add("directory_in_headers", SEVERITY_LOW,
                         f"the {directory.name} directory at RVA {_hex(directory.rva)} lies in the PE headers")
            if index not in (DIR_IAT, DIR_BOUND_IMPORT):
                ranges.append((directory.rva, end, directory.name))
        ranges.sort()
        for (_, end_a, name_a), (start_b, _, name_b) in zip(ranges, ranges[1:]):
            if start_b < end_a:
                self.add("directories_overlap", SEVERITY_LOW, f"the {name_a} and {name_b} directories overlap")
                break
        for index in (DIR_IMPORT, DIR_IAT):
            directory = pe.directory(index)
            section = pe.section_for_rva(directory.rva) if directory.rva else None
            if section is None or not section.executable:
                continue
            standard = section.short_name.lower() in _IMPORT_CODE_NAMES
            if section.writable or not standard:
                init = _driver_init(pe, section)
                self.add("imports_in_packer_section",
                         SEVERITY_MEDIUM if section.writable and not init else SEVERITY_LOW,
                         f"the {directory.name} directory lies in executable{' and writable' if section.writable else ''} "
                         f"section {_label(section)} (packer stubs keep their small import table there)"
                         + (_DRIVER_INIT_NOTE if init else ""))
                break

    # -- entry point ------------------------------------------------------

    def entry_point(self) -> None:
        pe = self.pe
        entry = pe.entry_point
        header = pe.optional_header
        if entry == 0:
            if not pe.is_dll and not pe.is_dotnet:
                self.add("entry_point_zero", SEVERITY_MEDIUM,
                         "the entry point is 0 in an executable (execution would start at the DOS header)")
            return
        if entry >= header.size_of_image:
            self.add("entry_outside_image", SEVERITY_HIGH,
                     f"entry point {_hex(entry)} is beyond SizeOfImage ({_hex(header.size_of_image)})")
            return
        section = pe.entry_section
        if section is None:
            if entry < header.size_of_headers:
                self.add("entry_in_headers", SEVERITY_HIGH, f"entry point {_hex(entry)} lies in the PE headers")
            else:
                self.add("entry_outside_sections", SEVERITY_HIGH, f"entry point {_hex(entry)} is not inside any section")
            return
        if not section.executable and not section.characteristics & SCN_CNT_CODE:
            self.add("entry_outside_code", SEVERITY_HIGH,
                     f"entry point {_hex(entry)} lies in section {_label(section)}, which is not executable")
        if section.writable:
            self.add("entry_in_writable_section", SEVERITY_MEDIUM,
                     f"entry point {_hex(entry)} lies in writable section {_label(section)}")
        if len(pe.sections) > 1 and section.index == pe.sections[-1].index:
            self.add("entry_in_last_section", SEVERITY_LOW,
                     f"entry point {_hex(entry)} lies in the last section {_label(section)}")
        if pe.rva_to_offset(entry) is None:
            self.add("entry_not_in_file", SEVERITY_HIGH,
                     f"no file data backs the entry point {_hex(entry)} (the code must be written at run time)")
        chain = self.chain
        if chain.hops:
            target = pe.section_for_rva(chain.final)
            if target is not None and target.index != section.index:
                self.add("entry_jumps_to_other_section", SEVERITY_MEDIUM,
                         f"the entry point in {_label(section)} jumps to RVA {_hex(chain.final)} in {_label(target)} "
                         f"({chain.describe()})")

    # -- checksum and timestamps -------------------------------------------

    def checksum(self) -> None:
        stored = self.pe.optional_header.checksum
        driver = _is_driver(self.pe)
        if stored == 0:
            if driver:
                self.add("checksum_missing_driver", SEVERITY_MEDIUM,
                         "the checksum of a driver is 0 (the kernel loads drivers only with a valid checksum)")
            return
        if self.computed_checksum is None or stored == self.computed_checksum:
            return
        self.add("checksum_mismatch", SEVERITY_MEDIUM if driver else SEVERITY_LOW,
                 f"stored checksum {_hex(stored)} differs from the computed {_hex(self.computed_checksum)}"
                 + (" (drivers need a valid checksum)" if driver else ""))

    def timestamps(self) -> None:
        pe = self.pe
        stamp = pe.timestamp
        if pe.is_reproducible_build and stamp:
            self.add("reproducible_build", SEVERITY_INFO,
                     f"reproducible build: the timestamp {_hex(stamp)} is a content hash, not a date")
            return
        if stamp == 0:
            self.add("timestamp_zero", SEVERITY_LOW, "the COFF timestamp is 0 (removed, or written by a tool that omits it)")
            return
        if stamp == 0xFFFFFFFF:
            self.add("timestamp_max", SEVERITY_MEDIUM, "the COFF timestamp is 0xFFFFFFFF")
            return
        if stamp > self.now + FUTURE_GRACE:
            self.add("timestamp_future", SEVERITY_MEDIUM, f"the COFF timestamp {format_timestamp(stamp)} lies in the future")
        elif stamp < PE_EPOCH:
            self.add("timestamp_before_1993", SEVERITY_LOW,
                     f"the COFF timestamp {format_timestamp(stamp)} predates the PE format")
        mismatched = sorted({entry.time_date_stamp for entry in pe.debug_entries
                             if entry.time_date_stamp not in (0, stamp)})
        if mismatched:
            self.add("timestamp_mismatch", SEVERITY_LOW,
                     f"debug directory timestamp {_hex(mismatched[0])} differs from the COFF timestamp {_hex(stamp)}")
        exports = pe.exports
        if (exports is not None and exports.time_date_stamp not in (0, 0xFFFFFFFF)
                and abs(exports.time_date_stamp - stamp) > FUTURE_GRACE):
            self.add("export_timestamp_mismatch", SEVERITY_LOW,
                     f"export directory timestamp {_hex(exports.time_date_stamp)} differs from the COFF timestamp {_hex(stamp)}")
        resources = pe.resources
        if resources is not None:
            odd = [value for value in resources.timestamps
                   if abs(value - stamp) > FUTURE_GRACE and PE_EPOCH <= value <= self.now + FUTURE_GRACE]
            if odd:
                self.add("resource_timestamp_mismatch", SEVERITY_LOW,
                         f"resource directory timestamp {format_timestamp(odd[0])} differs from the COFF timestamp")
        self._toolchain_date(stamp)

    def _toolchain_date(self, stamp: int) -> None:
        pe = self.pe
        header = pe.optional_header
        if self.rich_header is None or pe.is_dotnet:
            return  # only Microsoft's linker (which writes the Rich header) is dated
        source = f"linker version {header.linker_version}"
        released = toolset_release_date(header.major_linker_version, header.minor_linker_version)
        if released is not None and stamp < released - TOOLSET_GRACE:
            self.add("timestamp_predates_toolchain", SEVERITY_MEDIUM,
                     f"the COFF timestamp {format_timestamp(stamp)} is older than {source}, released "
                     f"{format_date(released)} (the timestamp was probably forged)")

    # -- imports, entropy and overlay ---------------------------------------

    def imports_and_entropy(self) -> None:
        pe = self.pe
        hottest: Optional[Tuple[float, Section]] = None
        resource = pe.resources.rva if pe.resources is not None else None
        for section, value in zip(pe.sections, self.entropies):
            if value >= self.threshold and section.size_of_raw_data:
                self.add("high_entropy_section", SEVERITY_MEDIUM if section.executable else SEVERITY_LOW,
                         f"section {_label(section)} has entropy {value:.2f} (compressed or encrypted data)")
                holds_resources = resource is not None and pe.section_for_rva(resource) is section
                if (hottest is None or value > hottest[0]) and not holds_resources:
                    hottest = (value, section)
        if pe.is_dotnet:
            return  # managed images import only mscoree.dll, or nothing at all
        count = pe.import_count + pe.delay_import_count
        delayed = f" ({pe.delay_import_count} delay-loaded)" if pe.delay_import_count else ""
        if count < FEW_IMPORTS and hottest is not None:
            self.add("few_imports_high_entropy", SEVERITY_HIGH,
                     f"only {count} imported function(s){delayed} and section {_label(hottest[1])} has entropy "
                     f"{hottest[0]:.2f} (typical of packed files)")
        elif count == 0 and (pe.entry_point or any(section.executable for section in pe.sections)) \
                and pe.optional_header.subsystem not in _BOOT_SUBSYSTEMS:  # boot and EFI applications import nothing
            self.add("no_imports", SEVERITY_LOW if pe.is_dll else SEVERITY_MEDIUM,
                     "the image has code but imports no functions")
        names = [function.name or "" for dll in pe.all_imports for function in dll.functions]
        if (count < DYNAMIC_IMPORT_LIMIT and any(name.startswith("LoadLibrary") for name in names)
                and "GetProcAddress" in names):
            self.add("dynamic_import_resolution", SEVERITY_LOW,
                     f"imports LoadLibrary and GetProcAddress with only {count} function(s) in total{delayed}")

    def overlay(self) -> None:
        pe = self.pe
        size = pe.file_size
        certificate = pe.certificate
        if certificate is not None and certificate[0] + certificate[1] > size:
            self.add("certificate_outside_file", SEVERITY_LOW,
                     f"the certificate table ({_hex(certificate[0])}, {certificate[1]} bytes) extends beyond the file")
        start = pe.overlay_offset
        if start is None:
            return
        info = self.overlay_info
        breakdown = overlay_breakdown(pe, self.reader.view, info)
        extra = breakdown.unexplained
        if extra == 0:
            return  # only the certificate table, symbol table, debug data or alignment padding
        explained = breakdown.explained
        # the counts of every piece are summed instead of joining copies of the pieces (the overlay can be
        # gigabytes); the skips reproduce read_upto's clamping, so the entropy is the joined bytes' bit for bit
        counts = [0] * 256
        view = self.reader.view
        for low, high in breakdown.pieces:
            if low < 0 or high <= low or low >= len(view):
                continue
            for index, count in enumerate(histogram(view[low:min(len(view), high)], self.poll)):
                counts[index] += count
        value = entropy_of_counts(counts)
        severity = SEVERITY_MEDIUM if extra >= LARGE_OVERLAY and value >= self.threshold else SEVERITY_LOW
        kind = f", {info.description}" if info.description else ""
        beyond = [_label(s) for s in pe.sections if s.size_of_raw_data and s.pointer_to_raw_data + s.size_of_raw_data > size]
        self.add("overlay", severity,
                 f"{extra} byte(s) of data after the image at {_hex(start)} (entropy {value:.2f}{kind})"
                 + (f" besides {' and '.join(explained)}" if explained else "")
                 + (f"; section {', '.join(beyond)} claims raw data beyond the end of the file" if beyond else ""))
        if info.embedded_pe is not None:
            self.add("overlay_contains_pe", SEVERITY_HIGH,
                     f"the overlay contains a PE image at file offset {_hex(start + info.embedded_pe)} (a dropper payload?)")

    def certificate(self) -> None:
        pe = self.pe
        found = pe.certificate
        if found is None:
            return
        offset, size = found
        table = parse_certificates(self.reader, offset, size)
        # a table running past the end of the file is certificate_outside_file already
        problems = [text for text in table.problems if "beyond the end of the file" not in text]
        # the cap notice first, so that the shortened detail still says entries were ignored
        problems.sort(key=lambda text: "the rest are ignored" not in text)
        if problems:
            self.add("certificate_malformed", SEVERITY_MEDIUM, _first_four(problems))
        padded = [entry for entry in table.entries if entry.trailing > 7 or entry.trailing_nonzero]
        for entry in padded[:4]:
            self.add("certificate_padding_data", SEVERITY_MEDIUM,
                     f"{entry.trailing} byte(s) follow the PKCS#7 data inside the certificate entry at {_hex(entry.offset)} "
                     "(data appended to a signed file without breaking the signature, CVE-2013-3900)")
        if table.slack >= 8 or table.slack_nonzero:
            self.add("certificate_padding_data", SEVERITY_MEDIUM,
                     f"{table.slack} byte(s) follow the last certificate entry inside the security directory")
        if len(table.entries) > 1:
            self.add("multiple_certificates", SEVERITY_LOW, f"the security directory holds {len(table.entries)} entries")
        if offset + size < pe.file_size:
            self.add("certificate_not_at_end", SEVERITY_LOW,
                     f"{pe.file_size - offset - size} byte(s) follow the certificate table (the signature is not last)")
        inside = [s for s in pe.sections if s.size_of_raw_data and
                  s.pointer_to_raw_data < offset + size and offset < s.pointer_to_raw_data + s.size_of_raw_data]
        if inside or offset < pe.optional_header.size_of_headers:
            where = f"section {_label(inside[0])}" if inside else "the PE headers"
            self.add("certificate_in_section", SEVERITY_MEDIUM, f"the certificate table at {_hex(offset)} lies in {where}")
        if not any(entry.certificate_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA for entry in table.entries) and table.entries:
            self.add("certificate_malformed", SEVERITY_MEDIUM, "no PKCS#7 (Authenticode) entry in the certificate table")

    # -- TLS, Rich header, CLR, exports, resources -----------------------------

    def tls(self) -> None:
        pe = self.pe
        try:
            directory: Optional[TlsDirectory] = parse_tls_directory(self.reader.view, pe)
        except ParseError as exc:
            self.add("tls_unreadable", SEVERITY_MEDIUM, f"TLS directory cannot be read: {exc}")
            return
        if directory is None:
            return
        callbacks = directory.callbacks
        if callbacks:
            listed = ", ".join(_hex(value) for value in callbacks[:8]) + (", ..." if len(callbacks) > 8 else "")
            self.add("tls_callbacks", SEVERITY_LOW,
                     f"{len(callbacks)} TLS callback(s) run before the entry point: {listed}")
        base = pe.image_base
        for value in callbacks:
            rva = value - base
            if not 0 <= rva < pe.optional_header.size_of_image:
                self.add("tls_callback_outside_image", SEVERITY_HIGH, f"TLS callback {_hex(value)} lies outside the image")
                continue
            section = pe.section_for_rva(rva)
            if section is None or (not section.executable and not section.characteristics & SCN_CNT_CODE):
                where = f"section {_label(section)}" if section is not None else "no section"
                self.add("tls_callback_not_code", SEVERITY_HIGH,
                         f"TLS callback {_hex(value)} lies in {where}, which is not executable")
            if rva == pe.entry_point and rva:
                self.add("tls_callback_is_entry", SEVERITY_LOW,
                         f"TLS callback {_hex(value)} is the entry point (the entry code also runs before the entry point)")
        if directory.problem:
            self.add("tls_callbacks_incomplete", SEVERITY_LOW, f"TLS callback array: {directory.problem}")
        self._tls_fields(directory)

    def _tls_fields(self, directory: TlsDirectory) -> None:
        pe = self.pe
        problems = []
        start, end = directory.start_address_of_raw_data, directory.end_address_of_raw_data
        for label, value in (("StartAddressOfRawData", start), ("EndAddressOfRawData", end)):
            if value and pe.va_to_rva(value) is None:
                problems.append(f"{label} {_hex(value)} lies outside the image")
        if start and end and start > end:
            problems.append(f"StartAddressOfRawData {_hex(start)} is after EndAddressOfRawData {_hex(end)}")
        index = directory.address_of_index
        rva = pe.va_to_rva(index) if index else None
        if index and rva is None:
            problems.append(f"AddressOfIndex {_hex(index)} lies outside the image")
        elif rva is not None:
            section = pe.section_for_rva(rva)
            if section is not None and not section.writable:
                problems.append(f"AddressOfIndex {_hex(index)} lies in read-only section {_label(section)}")
        if problems:
            self.add("tls_directory_invalid", SEVERITY_MEDIUM, "; ".join(problems))
        array = pe.va_to_rva(directory.address_of_callbacks) if directory.address_of_callbacks else None
        section = pe.section_for_rva(array) if array is not None else None
        if directory.callbacks and section is not None and section.writable:
            usual = section.short_name.lower() in (".crt", ".tls", ".data")
            self.add("tls_callbacks_writable", SEVERITY_INFO if usual else SEVERITY_LOW,
                     f"the TLS callback array lies in writable section {_label(section)} and can be changed at run time"
                     + (" (usual for this section name)" if usual else ""))

    def rich(self) -> None:
        header = self.rich_header
        pe = self.pe
        if header is None:
            stripped_version = pe.optional_header.major_linker_version, pe.optional_header.minor_linker_version
            runtime = any(dll.name.lower().startswith(_MSVC_RUNTIMES) for dll in pe.all_imports)
            if runtime and 6 <= stripped_version[0] <= 14 and stripped_version != (14, 0) and not pe.is_dotnet:
                self.add("rich_header_stripped", SEVERITY_LOW,
                         f"no Rich header although the linker version {pe.optional_header.linker_version} and the "
                         "Visual C++ runtime imports point to Microsoft link.exe (removed by a stripper or packer)")
            return
        if not header.checksum_valid:
            self.add("rich_checksum_invalid", SEVERITY_MEDIUM,
                     f"Rich header key {_hex(header.key)} does not match its checksum {_hex(header.computed_checksum)} "
                     "(the header was edited after linking)")
        if not header.padding_valid:
            self.add("rich_padding_invalid", SEVERITY_MEDIUM,
                     "the three DWORDs after DanS do not decode to zero (the Rich header was edited by hand)")
        major = pe.optional_header.major_linker_version
        if major in (2, 3) and not pe.is_dotnet:
            self.add("rich_linker_mismatch", SEVERITY_MEDIUM,
                     f"a Rich header (written only by Microsoft link.exe) together with linker version "
                     f"{pe.optional_header.linker_version} (as GNU ld or the Go linker write it)")

    def clr(self) -> None:
        pe = self.pe
        clr = pe.clr
        stubs = [function.name for dll in pe.all_imports if dll.name.lower() == "mscoree.dll"
                 for function in dll.functions if function.name in ("_CorExeMain", "_CorDllMain")]
        if stubs and not pe.is_dotnet:
            why = "the COM descriptor directory is not set" if clr is None else "the CLR header is not valid"
            self.add("mscoree_import_without_clr", SEVERITY_MEDIUM,
                     f"imports mscoree.dll!{stubs[0]} but {why}: the .NET start-up import does not make the image "
                     "an assembly (a native image posing as .NET, or a damaged one)")
        if clr is None:
            return
        if not clr.valid:
            self.add("clr_header_invalid", SEVERITY_HIGH,
                     "the COM descriptor directory is set but the CLR header is not valid (" + "; ".join(clr.problems)
                     + "): the image is native code that only pretends to be .NET")
            return
        if clr.notes:
            self.add("clr_metadata_unusual", SEVERITY_MEDIUM, "; ".join(clr.notes[:4]) + " (typical of .NET obfuscators)")
        if clr.native_entry_point:
            self.add("clr_native_entry_point", SEVERITY_INFO,
                     "the CLR header's entry point is native code (NATIVE_ENTRYPOINT), as in mixed-mode assemblies")

    def exports(self) -> None:
        pe = self.pe
        exports = pe.exports
        if exports is None:
            if pe.is_dll and not pe.is_dotnet and not _resource_only(pe):
                self.add("dll_without_exports", SEVERITY_LOW, "the DLL exports nothing")
            return
        damage = [text for text in exports.problems if text not in exports.limits]
        if damage:  # the cap notice stays in the detail, so a shortened detail still says exports were left out
            self.add("export_table_malformed", SEVERITY_MEDIUM, "; ".join(exports.problems[:4]))
        for text in exports.limits:
            self._limit(f"export directory: {text}")
        local = [item for item in exports.functions if item.forwarder is None]
        outside = [item for item in local if pe.section_for_rva(item.rva) is None]
        if outside:
            shown = ", ".join(item.name or f"#{item.ordinal}" for item in outside[:6])
            self.add("export_outside_image", SEVERITY_MEDIUM,
                     f"{len(outside)} export(s) point into the headers or outside every section: {shown}")
        mapped = [pe.section_for_rva(item.rva) for item in local]
        mapped_sections = [section for section in mapped if section is not None]
        if (mapped_sections and any(s.executable for s in pe.sections)
                and not any(section.executable or section.contains_code for section in mapped_sections)):
            self.add("export_outside_code", SEVERITY_LOW,
                     f"none of the {len(mapped_sections)} export(s) lies in an executable section")
        forwarded = exports.forwarded
        if forwarded and len(forwarded) == len(exports.functions):
            shown = ", ".join(item.forwarder or "" for item in forwarded[:4])
            self.add("proxy_dll", SEVERITY_LOW,
                     f"all {len(forwarded)} export(s) are forwarded ({shown}): typical of proxy DLLs used for DLL hijacking")
        elif forwarded:
            self.add("forwarded_exports", SEVERITY_INFO, f"{len(forwarded)} of {len(exports.functions)} export(s) are forwarded")
        if exports.name and self.file_name and _stem(exports.name) != _stem(self.file_name):
            shown = os.path.basename(self.file_name.replace("\\", "/"))  # a Windows path on every OS
            self.add("export_name_mismatch", SEVERITY_INFO,
                     f"the export directory names the DLL {exports.name!r}, the file is {shown!r}")

    def resources(self) -> None:
        pe = self.pe
        tree = pe.resources
        if tree is None:
            return
        loops = [text for text in tree.problems if "loop" in text]
        if loops:
            self.add("resource_loop", SEVERITY_HIGH, loops[0])
        others = [text for text in tree.problems if "loop" not in text]
        # a stopped walk puts its cap notice first; the cap alone is a plugin limit, not damage to the tree
        limit = tree.problems[0] if tree.truncated and tree.problems else None
        if any(text != limit for text in others):
            self.add("resource_tree_malformed", SEVERITY_MEDIUM, _first_four(others))
        if limit is not None:
            self._limit(f"resource tree: {limit}")
        view = self.reader.view
        ranges = []
        for entry in tree.entries:
            if entry.offset is None:
                continue
            size = min(entry.size, len(view) - entry.offset)
            if size <= 0:
                continue
            # every resource is checked: no budget, since the order of the resources is up to the file
            if resource_holds_pe(view, entry.offset, entry.size):
                self.add("embedded_pe_in_resource", SEVERITY_HIGH,
                         f"resource {entry.label} ({entry.size} bytes) holds a PE image")
            custom = isinstance(entry.type, str) or entry.type == RT_RCDATA
            if custom and size >= LARGE_RESOURCE:
                ranges.append((entry, (entry.offset, entry.offset + size)))
        if ranges:
            # only the bytes of these resources are counted, at most once each (overlapping resources included)
            values = span_entropies(view, [span for _, span in ranges], self.poll)
            hot = []
            media = []
            unchecked = 0
            for (entry, (low, high)), value in zip(ranges, values):
                if value < self.threshold:
                    continue
                # resources sharing their bytes are checked once; all checks share one work budget
                kind = media_format(view, low, high - low, self.media_checks)
                if self.media_checks.is_unchecked(low, high - low):
                    unchecked += 1
                if kind:
                    media.append((entry, value, kind))  # a format's own compression, not a hidden payload
                else:
                    hot.append((entry, value))
            if media:
                shown = ", ".join(f"{entry.label} ({kind}, {entry.size} bytes, {value:.2f})"
                                  for entry, value, kind in media[:6])
                self.add("compressed_media_resource", SEVERITY_INFO,
                         f"{len(media)} RCDATA or custom resource(s) with high entropy hold images, audio, fonts or "
                         f"other data of a known compressed format: {shown}" + (", ..." if len(media) > 6 else ""))
            if hot:
                shown = ", ".join(f"{entry.label} ({entry.size} bytes, {value:.2f})" for entry, value in hot[:6])
                self.add("high_entropy_resource", SEVERITY_LOW,
                         f"{len(hot)} RCDATA or custom resource(s) with high entropy (compressed or encrypted "
                         f"payloads): {shown}" + (", ..." if len(hot) > 6 else ""))
            if unchecked:
                self._limit(f"resources: {unchecked} high-entropy resource(s) not checked for a media format "
                            f"after {MAX_MEDIA_CHECK_WORK} units of structure checks; they count as high entropy")
        for entry in tree.of_type(RT_VERSION)[:1]:
            if entry.offset is None:
                continue
            info = parse_version_info(bytes(view[entry.offset:entry.offset + min(entry.size, 0x10000)]))
            original = info.get("OriginalFilename")
            name = os.path.basename(self.file_name.replace("\\", "/"))
            if original and name and _stem(original) != _stem(name) and not _looks_like_hash(name):
                self.add("original_filename_mismatch", SEVERITY_INFO,
                         f"the version information names the file {original!r}, the file is {name!r} (renamed?)")
        for entry in tree.of_type(RT_MANIFEST)[:1]:
            if entry.offset is None:
                continue
            level, _ = manifest_execution_level(bytes(view[entry.offset:entry.offset + min(entry.size, 0x10000)]))
            if level.lower() in ("requireadministrator", "highestavailable"):
                self.add("manifest_requires_admin", SEVERITY_INFO,
                         f"the manifest requests the execution level {level}")

    # -- DllCharacteristics, relocations, load configuration ------------------

    def dll_characteristics(self) -> None:
        pe = self.pe
        flags = pe.optional_header.dll_characteristics
        if _resource_only(pe):
            return
        relocations = pe.directory(DIR_BASERELOC)
        stripped = bool(pe.file_header.characteristics & IMAGE_FILE_RELOCS_STRIPPED)
        has_relocations = bool(relocations.rva and relocations.size) and not stripped
        if flags & DLLCHAR_DYNAMIC_BASE and not has_relocations and not pe.is_dotnet:
            reason = "relocations are stripped (IMAGE_FILE_RELOCS_STRIPPED)" if stripped else "there are no base relocations"
            self.add("aslr_without_relocations", SEVERITY_MEDIUM if pe.is_dll else SEVERITY_LOW,
                     f"DYNAMIC_BASE is set but {reason}, so ASLR silently does not apply"
                     + (" and the DLL fails to load when its base is taken" if pe.is_dll else ""))
        elif pe.is_dll and not has_relocations and not pe.is_dotnet:
            self.add("dll_without_relocations", SEVERITY_LOW,
                     "the DLL has no base relocations and fails to load when its preferred base is taken")
        modern = self.rich_header is not None and pe.optional_header.major_linker_version >= 10
        missing = [name for bit, name in ((DLLCHAR_DYNAMIC_BASE, "DYNAMIC_BASE"), (DLLCHAR_NX_COMPAT, "NX_COMPAT"))
                   if not flags & bit]
        if (modern and missing and not _is_driver(pe) and not pe.is_dotnet
                and pe.optional_header.subsystem not in _BOOT_SUBSYSTEMS):  # boot and EFI applications
            self.add("mitigations_disabled", SEVERITY_LOW,
                     f"{' and '.join(missing)} not set although linker {pe.optional_header.linker_version} enables "
                     "them by default (turned off on purpose)")
        if flags & DLLCHAR_FORCE_INTEGRITY and pe.certificate is None:
            self.add("force_integrity_unsigned", SEVERITY_INFO,
                     "FORCE_INTEGRITY is set but the file has no embedded signature; Windows loads it only when a "
                     "catalog signature covers it")
        config = pe.load_config
        if flags & DLLCHAR_GUARD_CF and config is not None and not config.problem:
            if config.guard_flags is None or not config.guard_flags & GUARD_CF_INSTRUMENTED:
                self.add("guard_cf_inconsistent", SEVERITY_LOW,
                         "GUARD_CF is set but the load configuration's GuardFlags do not mark the image as "
                         "instrumented for Control Flow Guard (the flag was set after linking)")
        if flags & DLLCHAR_NO_SEH and config is not None and not pe.is_pe32_plus and (config.se_handler_count or 0) > 0:
            self.add("no_seh_with_handlers", SEVERITY_LOW,
                     f"NO_SEH is set but the load configuration lists {config.se_handler_count} SafeSEH handler(s)")

    def load_config(self) -> None:
        pe = self.pe
        config = pe.load_config
        if config is None:
            return
        if config.problem:
            self.add("load_config_invalid", SEVERITY_MEDIUM, f"load configuration: {config.problem}")
            return
        legacy = (XP_COMPATIBLE_SIZE,) if not pe.is_pe32_plus else (0x70,)
        if config.directory_size != config.size and config.directory_size not in legacy:
            self.add("load_config_size_mismatch", SEVERITY_LOW,
                     f"the load configuration directory is {config.directory_size} bytes but the structure says {config.size}")
        cookie = config.security_cookie
        if cookie and pe.va_to_rva(cookie) is None:
            self.add("security_cookie_outside_image", SEVERITY_LOW,
                     f"the SecurityCookie address {_hex(cookie)} lies outside the image")

    # -- parser warnings ------------------------------------------------------

    def _limit(self, detail: str) -> None:
        """A parser cap was reached: the counts it affects are lower bounds (the report says "at least")."""
        self.add("parser_limit_reached", SEVERITY_INFO,
                 f"{detail} (a limit of PE Triage, not damage to the file; the count is a lower bound)")

    def warnings(self) -> None:
        limits = self.pe.limits
        for text in limits:
            self._limit(f"imports: {text}")
        warnings = [text for text in self.pe.warnings if text not in limits]
        for warning in warnings[:MAX_WARNING_ANOMALIES]:
            self.add("malformed_structure", SEVERITY_LOW, warning)
        if len(warnings) > MAX_WARNING_ANOMALIES:
            self.add("malformed_structure", SEVERITY_LOW,
                     f"{len(warnings) - MAX_WARNING_ANOMALIES} more structural problem(s)")


def _first_four(problems: Sequence[str]) -> str:
    """The first four ``problems`` joined, and how many more there are."""
    text = "; ".join(problems[:4])
    return text + (f" ({len(problems) - 4} more)" if len(problems) > 4 else "")


def section_entropies_of(pe: PEInfo, data: Buffer) -> Tuple[List[float], float]:
    """Entropy of every section's raw data (as the loader maps it) and of the whole file."""
    return range_entropies(data, [pe.section_raw_range(section) for section in pe.sections])


def score_anomalies(
    pe: PEInfo,
    data: Buffer,
    now: Optional[int] = None,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    *,
    section_entropies: Optional[Sequence[float]] = None,
    computed_checksum: Optional[int] = None,
    file_name: str = "",
    chain: Optional[EntryChain] = None,
    overlay: Optional[OverlayInfo] = None,
    poll: Optional[Callable[[], None]] = None,
    media_checks: Optional[MediaChecks] = None,
) -> List[Anomaly]:
    """Run every anomaly check on ``pe`` (parsed from ``data``), most severe first.

    ``now`` (seconds since 1970, UTC) is the reference for "timestamp in the
    future"; it defaults to the current time.  ``file_name`` enables the
    checks that compare names in the file with its actual name.  The other
    keyword arguments may be passed when the caller already has them;
    ``poll`` is called once per MiB of counted data (an exception it raises,
    for example to cancel, propagates).  ``media_checks`` shares the media
    structure check results and work budget with other steps of a triage.
    """
    reader = ByteReader(data)
    if section_entropies is None:
        section_entropies = range_entropies(reader.view, [pe.section_raw_range(s) for s in pe.sections], poll)[0]
    if computed_checksum is None:
        try:
            computed_checksum = compute_pe_checksum(reader.view, checksum_field_offset(pe.e_lfanew))
        except ParseError:
            computed_checksum = None
    if chain is None:
        chain = follow_entry(pe, reader.view)
    if overlay is None:
        overlay = classify_overlay(reader.view, pe.overlay_offset) if pe.overlay_offset is not None else OverlayInfo()
    try:
        rich: Optional[RichHeader] = parse_rich_header(reader.view)
    except ParseError:
        rich = None  # data is not the buffer pe was parsed from
    checks = _Checks(pe, reader, int(time.time()) if now is None else int(now), float(entropy_threshold),
                     list(section_entropies), computed_checksum, str(file_name), chain, overlay, rich, poll,
                     media_checks)
    for check in (checks.sections, checks.headers, checks.directories, checks.entry_point, checks.checksum,
                  checks.timestamps, checks.imports_and_entropy, checks.overlay, checks.certificate, checks.tls,
                  checks.rich, checks.clr, checks.exports, checks.resources, checks.dll_characteristics,
                  checks.load_config, checks.warnings):
        check()
    return checks.result()
