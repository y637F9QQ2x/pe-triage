"""Triage of one file: runs every check and collects the results in a :class:`TriageReport`."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .anomalies import DEFAULT_ENTROPY_THRESHOLD, Anomaly, anomaly_score, overlay_breakdown, score_anomalies
from .certificate import parse_certificates
from .checksum import checksum_field_offset, compute_pe_checksum
from .clr import clr_flag_names
from .entropy import range_entropies, span_entropies
from .entry import follow_entry
from .errors import ParseError
from .imphash import compute_imphash
from .overlay import MediaChecks, OverlayInfo, classify_overlay, media_format, resource_holds_pe
from .pe_parser import (
    DLL_CHARACTERISTICS,
    FILE_CHARACTERISTICS,
    IMAGE_FILE_DLL,
    flag_names,
    machine_name,
    parse_pe,
    subsystem_name,
)
from .reader import Buffer, ByteReader
from .resources import RT_MANIFEST, RT_RCDATA, RT_VERSION, manifest_execution_level, parse_version_info
from .rich_header import RichEntry, parse_rich_header
from .signatures import CATEGORY_PACKER, CATEGORY_PROTECTOR, Detection, detect_packer_compiler
from .timefmt import format_timestamp
from .tls import parse_tls_directory
from .userdb import UserDatabase

__all__ = [
    "REPORT_SCHEMA",
    "SectionSummary",
    "RichSummary",
    "ResourceSummary",
    "CertificateSummary",
    "TriageReport",
    "triage",
    "MAX_REPORTED_RESOURCES",
]

#: Version of the report layout (stored with every serialised report).
REPORT_SCHEMA = 2
#: Resources listed in a report at most (the largest ones).
MAX_REPORTED_RESOURCES = 64
#: Longest user-signature status kept (the stored state accepts no more).
MAX_STATUS = 65536
#: Bytes hashed between two cancellation polls.
_HASH_CHUNK = 16 * 1024 * 1024

Progress = Callable[[str], None]


@dataclass(frozen=True)
class SectionSummary:
    """A section as the report shows it (raw values plus the entropy of its file data)."""

    index: int
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    entropy: float

    @property
    def flags(self) -> str:
        return (("R" if self.characteristics & 0x40000000 else "-")
                + ("W" if self.characteristics & 0x80000000 else "-")
                + ("X" if self.characteristics & 0x20000000 else "-"))


@dataclass(frozen=True)
class RichSummary:
    """The decoded Rich header."""

    offset: int
    key: int
    computed_checksum: int
    checksum_valid: bool
    richhash: str
    entries: Tuple[RichEntry, ...]
    padding_valid: bool = True


@dataclass(frozen=True)
class ResourceSummary:
    """One resource: type and name (numbers as text), language, RVA, size, entropy and what it holds."""

    type: str
    name: str
    language: int
    rva: int
    size: int
    entropy: float
    kind: str = ""


@dataclass(frozen=True)
class CertificateSummary:
    offset: int
    length: int
    revision: int
    certificate_type: int


@dataclass(frozen=True)
class TriageReport:
    """Everything triage found out about one file.

    ``error`` is non-empty when the file could not be parsed as a PE image;
    only the name, size and hashes (and the triage context) are meaningful
    then.  Addresses are RVAs except ``image_base`` and ``tls_callbacks``
    (virtual addresses, relative to the preferred image base).
    """

    file_name: str
    file_size: int
    md5: str
    sha1: str
    sha256: str
    error: str = ""
    pe32_plus: bool = False
    machine: int = 0
    characteristics: int = 0
    subsystem: int = 0
    dll_characteristics: int = 0
    image_base: int = 0
    entry_point: int = 0
    entry_section: str = ""
    size_of_image: int = 0
    timestamp: int = 0
    linker_version: str = ""
    checksum_stored: int = 0
    checksum_computed: Optional[int] = None
    imphash: str = ""
    import_dlls: int = 0
    import_functions: int = 0
    dotnet: bool = False
    pdb_path: str = ""
    overlay_offset: Optional[int] = None
    overlay_size: int = 0
    tls_callbacks: Tuple[int, ...] = ()
    rich: Optional[RichSummary] = None
    sections: Tuple[SectionSummary, ...] = ()
    detections: Tuple[Detection, ...] = ()
    anomalies: Tuple[Anomaly, ...] = ()
    score: int = 0
    warnings: Tuple[str, ...] = ()
    schema: int = REPORT_SCHEMA
    # added in schema 2
    triaged_at: int = 0
    tool_version: str = ""
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD
    user_signatures: str = ""
    file_entropy: float = 0.0
    entry_hops: Tuple[Tuple[int, str], ...] = ()
    delay_import_dlls: int = 0
    delay_import_functions: int = 0
    clr_flags: int = 0
    clr_runtime: str = ""
    clr_metadata_version: str = ""
    clr_problem: str = ""
    export_name: str = ""
    export_count: int = 0
    export_forwarded: int = 0
    overlay_type: str = ""
    version_info: Tuple[Tuple[str, str], ...] = ()
    manifest_level: str = ""
    resources: Tuple[ResourceSummary, ...] = ()
    resource_count: int = 0
    certificates: Tuple[CertificateSummary, ...] = ()
    reproducible_build: bool = False
    #: Overlay bytes no known structure explains (None: not recorded, in reports of older versions).
    overlay_unexplained: Optional[int] = None
    overlay_explained: Tuple[str, ...] = ()
    #: True when a parser cap was reached: the matching count is then a lower bound ("at least N").
    imports_truncated: bool = False
    delay_imports_truncated: bool = False
    exports_truncated: bool = False
    resources_truncated: bool = False
    #: True when version strings, blocks or long values were left out of ``version_info``.
    version_info_truncated: bool = False
    #: User ``content`` signatures left unchecked because the content search budget was used up.
    user_content_unchecked: int = 0

    @property
    def ok(self) -> bool:
        return not self.error

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & IMAGE_FILE_DLL)

    @property
    def machine_name(self) -> str:
        return machine_name(self.machine)

    @property
    def subsystem_name(self) -> str:
        return subsystem_name(self.subsystem)

    @property
    def timestamp_text(self) -> str:
        """The COFF timestamp with its date, or marked as a content hash for reproducible builds."""
        if self.reproducible_build and self.timestamp:
            return f"{self.timestamp:#010x} (reproducible build: content hash, not a date)"
        return format_timestamp(self.timestamp)

    @property
    def entry_va(self) -> int:
        """Entry point as a virtual address relative to the preferred image base."""
        return self.image_base + self.entry_point

    @property
    def entry_target(self) -> Optional[int]:
        """RVA the entry point's jump chain ends at (None without jumps)."""
        return self.entry_hops[-1][0] if self.entry_hops else None

    @property
    def packers(self) -> Tuple[Detection, ...]:
        """Detections of packers and protectors."""
        return tuple(item for item in self.detections if item.category in (CATEGORY_PACKER, CATEGORY_PROTECTOR))

    @property
    def file_flags(self) -> List[str]:
        return flag_names(self.characteristics, FILE_CHARACTERISTICS)

    @property
    def dll_flags(self) -> List[str]:
        return flag_names(self.dll_characteristics, DLL_CHARACTERISTICS)

    @property
    def clr_flag_names(self) -> List[str]:
        return clr_flag_names(self.clr_flags)


def _hashes(view: memoryview, poll: Optional[Callable[[], None]] = None) -> Tuple[str, str, str]:
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    for start in range(0, len(view), _HASH_CHUNK):
        if poll is not None and start:
            poll()
        chunk = view[start:start + _HASH_CHUNK]
        md5.update(chunk)
        sha1.update(chunk)
        sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def _key(value: object) -> str:
    return value if isinstance(value, str) else str(value)


def _resources(pe, view: memoryview, threshold: float, poll: Optional[Callable[[], None]] = None,
               media_checks: Optional[MediaChecks] = None,
               ) -> Tuple[Tuple[ResourceSummary, ...], Tuple[Tuple[str, str], ...], str, bool]:
    tree = pe.resources
    if tree is None:
        return (), (), "", False
    version: Tuple[Tuple[str, str], ...] = ()
    version_truncated = False
    level = ""
    for entry in tree.of_type(RT_VERSION)[:1]:
        if entry.offset is not None:
            info = parse_version_info(bytes(view[entry.offset:entry.offset + min(entry.size, 0x10000)]))
            version = info.strings
            version_truncated = info.truncated or entry.size > 0x10000
    for entry in tree.of_type(RT_MANIFEST)[:1]:
        if entry.offset is not None:
            level = manifest_execution_level(bytes(view[entry.offset:entry.offset + min(entry.size, 0x10000)]))[0]
    largest = sorted((entry for entry in tree.entries if entry.offset is not None), key=lambda item: -item.size)
    chosen = largest[:MAX_REPORTED_RESOURCES]
    spans = []
    for entry in chosen:
        size = max(0, min(entry.size, len(view) - entry.offset))  # type: ignore[operator]
        spans.append((entry.offset, entry.offset + size))  # type: ignore[operator]
    # every listed resource gets its entropy; only the bytes of the listed resources are counted
    values = span_entropies(view, spans, poll) if spans else []
    summaries = []
    for entry, value, (start, end) in zip(chosen, values, spans):
        kind = ""
        if resource_holds_pe(view, entry.offset, entry.size):  # type: ignore[arg-type]  # as embedded_pe_in_resource
            kind = "PE image"
        elif end > start and value >= threshold and (isinstance(entry.type, str) or entry.type == RT_RCDATA):
            # as high_entropy_resource: a known compressed format (an image, audio, a font) is named instead
            kind = media_format(view, start, end - start, media_checks) or "high entropy"
        summaries.append(ResourceSummary(entry.type_name, _key(entry.name), entry.language, entry.data_rva,
                                         entry.size, round(value, 3), kind))
    return tuple(summaries), version, level, version_truncated


def triage(
    data: Buffer,
    name: str = "",
    *,
    now: Optional[int] = None,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    progress: Optional[Progress] = None,
    user_signatures: Optional[UserDatabase] = None,
    user_signature_status: str = "",
    tool_version: str = "",
) -> TriageReport:
    """Triage the file content ``data``.

    Never raises for malformed input: a file that is not a PE image yields a
    report whose ``error`` says why.  ``now`` (seconds since 1970, UTC) is
    the reference time for timestamp checks and is stored as the triage time
    (default: the current time).  ``progress`` is called with a short phase
    description before each step and again, with the same description, for
    every MiB of data the long phases count or search; an exception it
    raises (for example to cancel) propagates to the caller.
    ``user_signatures`` adds a user signature database;
    ``user_signature_status`` and ``tool_version`` are stored in the report
    as context.
    """
    phase = [""]

    def step(message: str) -> None:
        phase[0] = message
        if progress is not None:
            progress(message)

    def repeat() -> None:
        step(phase[0])

    poll: Optional[Callable[[], None]] = repeat if progress is not None else None

    moment = int(time.time()) if now is None else int(now)
    view = ByteReader(data).view
    content = data if isinstance(data, bytes) else bytes(view)
    if user_signatures is not None and not user_signature_status:
        user_signature_status = user_signatures.summary
    user_signature_status = str(user_signature_status)[:MAX_STATUS]
    context = dict(triaged_at=moment, tool_version=str(tool_version), entropy_threshold=float(entropy_threshold),
                   user_signatures=str(user_signature_status))
    step("hashing the file")
    md5, sha1, sha256 = _hashes(view, poll)
    base = dict(file_name=str(name), file_size=len(view), md5=md5, sha1=sha1, sha256=sha256, **context)
    step("parsing the PE headers")
    try:
        pe = parse_pe(content)
    except ParseError as exc:
        return TriageReport(error=str(exc), **base)  # type: ignore[arg-type]
    step("computing section entropy")
    entropies, file_entropy = range_entropies(content, [pe.section_raw_range(section) for section in pe.sections],
                                              poll)
    try:
        computed: Optional[int] = compute_pe_checksum(content, checksum_field_offset(pe.e_lfanew), poll)
    except ParseError:
        computed = None
    step("decoding the Rich header, TLS directory and resources")
    rich_header = parse_rich_header(content)
    rich = None
    if rich_header is not None:
        rich = RichSummary(rich_header.offset, rich_header.key, rich_header.computed_checksum,
                           rich_header.checksum_valid, rich_header.richhash, rich_header.entries,
                           rich_header.padding_valid)
    try:
        tls = parse_tls_directory(content, pe)
    except ParseError:
        tls = None
    media_checks = MediaChecks(poll=poll)  # one media check budget and result store for the whole triage
    resources, version_info, manifest_level, version_truncated = _resources(pe, view, float(entropy_threshold), poll,
                                                                            media_checks)
    chain = follow_entry(pe, content)
    overlay = classify_overlay(content, pe.overlay_offset) if pe.overlay_offset is not None else OverlayInfo()
    step("matching packer and compiler signatures")
    unchecked: List[int] = []
    detections = detect_packer_compiler(pe, content, user_signatures=user_signatures, chain=chain, overlay=overlay,
                                        poll=poll, unchecked=unchecked)
    step("scoring anomalies")
    anomalies = score_anomalies(pe, content, moment, entropy_threshold, section_entropies=entropies,
                                computed_checksum=computed, file_name=str(name), chain=chain, overlay=overlay,
                                poll=poll, media_checks=media_checks)
    breakdown = overlay_breakdown(pe, content, overlay)
    certificates: Tuple[CertificateSummary, ...] = ()
    if pe.certificate is not None:
        table = parse_certificates(ByteReader(content), *pe.certificate)
        certificates = tuple(CertificateSummary(entry.offset, entry.length, entry.revision, entry.certificate_type)
                             for entry in table.entries)
    entry_section = pe.entry_section
    header = pe.optional_header
    clr = pe.clr
    exports = pe.exports
    return TriageReport(
        pe32_plus=pe.is_pe32_plus,
        machine=pe.file_header.machine,
        characteristics=pe.file_header.characteristics,
        subsystem=header.subsystem,
        dll_characteristics=header.dll_characteristics,
        image_base=header.image_base,
        entry_point=header.address_of_entry_point,
        entry_section=entry_section.name if entry_section is not None else "",
        size_of_image=header.size_of_image,
        timestamp=pe.timestamp,
        linker_version=header.linker_version,
        checksum_stored=header.checksum,
        checksum_computed=computed,
        imphash=compute_imphash(pe.import_tuples()),
        import_dlls=len(pe.imports),
        import_functions=pe.import_count,
        dotnet=pe.is_dotnet,
        pdb_path=pe.pdb_path,
        overlay_offset=pe.overlay_offset,
        overlay_size=pe.overlay_size,
        tls_callbacks=tls.callbacks if tls is not None else (),
        rich=rich,
        sections=tuple(
            SectionSummary(section.index, section.name, section.virtual_address, section.virtual_size,
                           section.pointer_to_raw_data, section.size_of_raw_data, section.characteristics,
                           entropy)
            for section, entropy in zip(pe.sections, entropies)
        ),
        detections=tuple(detections),
        anomalies=tuple(anomalies),
        score=anomaly_score(anomalies),
        warnings=pe.warnings,
        file_entropy=round(file_entropy, 6),
        entry_hops=tuple((hop.target, hop.kind) for hop in chain.hops),
        delay_import_dlls=len(pe.delay_imports),
        delay_import_functions=pe.delay_import_count,
        clr_flags=clr.flags if clr is not None else 0,
        clr_runtime=clr.runtime_version if clr is not None and clr.valid else "",
        clr_metadata_version=clr.metadata_version if clr is not None else "",
        clr_problem="; ".join(clr.problems) if clr is not None else "",
        export_name=exports.name if exports is not None else "",
        export_count=len(exports.functions) if exports is not None else 0,
        export_forwarded=len(exports.forwarded) if exports is not None else 0,
        overlay_type=overlay.description,
        version_info=version_info,
        manifest_level=manifest_level,
        resources=resources,
        resource_count=len(pe.resources.entries) if pe.resources is not None else 0,
        certificates=certificates,
        reproducible_build=pe.is_reproducible_build,
        overlay_unexplained=breakdown.unexplained if pe.overlay_offset is not None else None,
        overlay_explained=breakdown.explained,
        imports_truncated=pe.imports_truncated,
        delay_imports_truncated=pe.delay_imports_truncated,
        exports_truncated=exports.truncated if exports is not None else False,
        resources_truncated=pe.resources.truncated if pe.resources is not None else False,
        version_info_truncated=version_truncated,
        user_content_unchecked=sum(unchecked),
        **base,  # type: ignore[arg-type]
    )
