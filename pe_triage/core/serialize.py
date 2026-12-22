"""JSON form of triage reports and of the per-binary state stored in Binary Ninja databases.

Writing is deterministic (sorted keys, no whitespace variation).  Reading
treats the text as untrusted: it is size-capped, every field is type- and
range-checked, lists are length-capped, and any problem raises
:class:`~.errors.ParseError`.  Unknown keys are ignored so that newer
versions can add fields, and documents of the previous layout (report
schema 1, state version 1) are still read: fields added later take their
default values.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple, TypeVar, Union

from .anomalies import SEVERITIES, Anomaly
from .errors import ParseError
from .report import (
    REPORT_SCHEMA,
    CertificateSummary,
    ResourceSummary,
    RichSummary,
    SectionSummary,
    TriageReport,
)
from .rich_header import RichEntry
from .signatures import CATEGORIES, Detection

__all__ = [
    "REPORT_FORMAT",
    "STATE_FORMAT",
    "STATE_VERSION",
    "MAX_JSON_LENGTH",
    "TriageState",
    "report_to_dict",
    "report_from_dict",
    "report_to_json",
    "report_from_json",
    "state_to_json",
    "state_from_json",
]

REPORT_FORMAT = "pe-triage-report"
STATE_FORMAT = "pe-triage-state"
STATE_VERSION = 2
#: Report schemas this version reads.
READABLE_SCHEMAS = (1, 2)
#: State versions this version reads.
READABLE_STATE_VERSIONS = (1, 2)
#: Longest JSON text that is parsed.
MAX_JSON_LENGTH = 16 * 1024 * 1024
MAX_STRING = 65536
MAX_ITEMS = 65536
U64 = (1 << 64) - 1
U32 = (1 << 32) - 1
U16 = (1 << 16) - 1

T = TypeVar("T")


@dataclass(frozen=True)
class TriageState:
    """What the plugin stores in a database: the report and the addresses it annotated."""

    report: TriageReport
    comments: Tuple[int, ...] = ()
    functions: Tuple[int, ...] = ()
    symbols: Tuple[int, ...] = ()
    tags: Tuple[int, ...] = ()


# ---------------------------------------------------------------------------
# writing
# ---------------------------------------------------------------------------

def _rich_to_dict(rich: RichSummary) -> Dict[str, Any]:
    return {
        "offset": rich.offset,
        "key": rich.key,
        "computed_checksum": rich.computed_checksum,
        "checksum_valid": rich.checksum_valid,
        "richhash": rich.richhash,
        "entries": [[entry.tool_id, entry.version, entry.count] for entry in rich.entries],
        "padding_valid": rich.padding_valid,
    }


def report_to_dict(report: TriageReport) -> Dict[str, Any]:
    """JSON-compatible dict of ``report`` (lists for tuples, nested dicts for records)."""
    return {
        "format": REPORT_FORMAT,
        "schema": report.schema,
        "file_name": report.file_name,
        "file_size": report.file_size,
        "md5": report.md5,
        "sha1": report.sha1,
        "sha256": report.sha256,
        "error": report.error,
        "pe32_plus": report.pe32_plus,
        "machine": report.machine,
        "characteristics": report.characteristics,
        "subsystem": report.subsystem,
        "dll_characteristics": report.dll_characteristics,
        "image_base": report.image_base,
        "entry_point": report.entry_point,
        "entry_section": report.entry_section,
        "size_of_image": report.size_of_image,
        "timestamp": report.timestamp,
        "linker_version": report.linker_version,
        "checksum_stored": report.checksum_stored,
        "checksum_computed": report.checksum_computed,
        "imphash": report.imphash,
        "import_dlls": report.import_dlls,
        "import_functions": report.import_functions,
        "dotnet": report.dotnet,
        "pdb_path": report.pdb_path,
        "overlay_offset": report.overlay_offset,
        "overlay_size": report.overlay_size,
        "tls_callbacks": list(report.tls_callbacks),
        "rich": _rich_to_dict(report.rich) if report.rich is not None else None,
        "sections": [
            {
                "index": section.index,
                "name": section.name,
                "virtual_address": section.virtual_address,
                "virtual_size": section.virtual_size,
                "raw_offset": section.raw_offset,
                "raw_size": section.raw_size,
                "characteristics": section.characteristics,
                "entropy": section.entropy,
            }
            for section in report.sections
        ],
        "detections": [
            {"name": item.name, "confidence": item.confidence, "evidence": list(item.evidence), "category": item.category}
            for item in report.detections
        ],
        "anomalies": [{"name": item.name, "severity": item.severity, "detail": item.detail} for item in report.anomalies],
        "score": report.score,
        "warnings": list(report.warnings),
        "triaged_at": report.triaged_at,
        "tool_version": report.tool_version,
        "entropy_threshold": report.entropy_threshold,
        "user_signatures": report.user_signatures,
        "file_entropy": report.file_entropy,
        "entry_hops": [[target, kind] for target, kind in report.entry_hops],
        "delay_import_dlls": report.delay_import_dlls,
        "delay_import_functions": report.delay_import_functions,
        "clr_flags": report.clr_flags,
        "clr_runtime": report.clr_runtime,
        "clr_metadata_version": report.clr_metadata_version,
        "clr_problem": report.clr_problem,
        "export_name": report.export_name,
        "export_count": report.export_count,
        "export_forwarded": report.export_forwarded,
        "overlay_type": report.overlay_type,
        "version_info": [[key, value] for key, value in report.version_info],
        "manifest_level": report.manifest_level,
        "resources": [
            {"type": item.type, "name": item.name, "language": item.language, "rva": item.rva, "size": item.size,
             "entropy": item.entropy, "kind": item.kind}
            for item in report.resources
        ],
        "resource_count": report.resource_count,
        "certificates": [[item.offset, item.length, item.revision, item.certificate_type]
                         for item in report.certificates],
        "reproducible_build": report.reproducible_build,
        "overlay_unexplained": report.overlay_unexplained,
        "overlay_explained": list(report.overlay_explained),
        "imports_truncated": report.imports_truncated,
        "delay_imports_truncated": report.delay_imports_truncated,
        "exports_truncated": report.exports_truncated,
        "resources_truncated": report.resources_truncated,
        "version_info_truncated": report.version_info_truncated,
        "user_content_unchecked": report.user_content_unchecked,
    }


def _dumps(value: Any, indent: Optional[int] = None) -> str:
    separators = (",", ": ") if indent is not None else (",", ":")
    return json.dumps(value, sort_keys=True, separators=separators, indent=indent, ensure_ascii=True, allow_nan=False)


def report_to_json(report: TriageReport, indent: Optional[int] = None) -> str:
    """Deterministic JSON text of ``report`` (compact, or pretty-printed with ``indent``)."""
    return _dumps(report_to_dict(report), indent)


def state_to_json(state: TriageState) -> str:
    return _dumps({
        "format": STATE_FORMAT,
        "version": STATE_VERSION,
        "report": report_to_dict(state.report),
        "comments": sorted(set(state.comments)),
        "functions": sorted(set(state.functions)),
        "symbols": sorted(set(state.symbols)),
        "tags": sorted(set(state.tags)),
    })


# ---------------------------------------------------------------------------
# reading
# ---------------------------------------------------------------------------

def _reject_constant(name: str) -> Any:
    raise ParseError(f"JSON constant {name} is not allowed")


def _load(text: Union[str, bytes, bytearray]) -> Any:
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_JSON_LENGTH:
            raise ParseError(f"JSON document is larger than {MAX_JSON_LENGTH} bytes")
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ParseError(f"JSON document is not UTF-8: {exc}") from None
    if not isinstance(text, str):
        raise ParseError("JSON document must be text")
    if len(text) > MAX_JSON_LENGTH:
        raise ParseError(f"JSON document is longer than {MAX_JSON_LENGTH} characters")
    try:
        return json.loads(text, parse_constant=_reject_constant)
    except ParseError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ParseError(f"invalid JSON: {exc}") from None


def _dict(value: Any, where: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ParseError(f"{where} must be an object")
    return value


def _get(obj: Dict[str, Any], key: str, where: str) -> Any:
    if key not in obj:
        raise ParseError(f"{where}: missing {key!r}")
    return obj[key]


def _int(obj: Dict[str, Any], key: str, where: str, maximum: int = U64) -> int:
    value = _get(obj, key, where)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise ParseError(f"{where}: {key!r} must be an integer between 0 and {maximum}")
    return value


def _optional_int(obj: Dict[str, Any], key: str, where: str, maximum: int = U64) -> Optional[int]:
    if _get(obj, key, where) is None:
        return None
    return _int(obj, key, where, maximum)


def _bool(obj: Dict[str, Any], key: str, where: str) -> bool:
    value = _get(obj, key, where)
    if not isinstance(value, bool):
        raise ParseError(f"{where}: {key!r} must be true or false")
    return value


def _float(obj: Dict[str, Any], key: str, where: str, low: float, high: float) -> float:
    value = _get(obj, key, where)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ParseError(f"{where}: {key!r} must be a number")
    try:
        value = float(value)
    except OverflowError:
        raise ParseError(f"{where}: {key!r} must be between {low} and {high}") from None
    if not math.isfinite(value) or not low <= value <= high:
        raise ParseError(f"{where}: {key!r} must be between {low} and {high}")
    return value


def _str(obj: Dict[str, Any], key: str, where: str, limit: int = MAX_STRING) -> str:
    value = _get(obj, key, where)
    if not isinstance(value, str) or len(value) > limit:
        raise ParseError(f"{where}: {key!r} must be a string of at most {limit} characters")
    return value


def _choice(obj: Dict[str, Any], key: str, where: str, allowed: Tuple[str, ...]) -> str:
    value = _str(obj, key, where)
    if value not in allowed:
        raise ParseError(f"{where}: {key!r} must be one of {', '.join(allowed)}")
    return value


def _items(obj: Dict[str, Any], key: str, where: str, read: Callable[[Any, str], T], limit: int = MAX_ITEMS) -> Tuple[T, ...]:
    value = _get(obj, key, where)
    if not isinstance(value, list) or len(value) > limit:
        raise ParseError(f"{where}: {key!r} must be a list of at most {limit} items")
    return tuple(read(item, f"{where}.{key}[{index}]") for index, item in enumerate(value))


def _plain_int(value: Any, where: str, maximum: int = U64) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise ParseError(f"{where} must be an integer between 0 and {maximum}")
    return value


def _plain_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or len(value) > MAX_STRING:
        raise ParseError(f"{where} must be a string of at most {MAX_STRING} characters")
    return value


def _optional(obj: Dict[str, Any], key: str, default: Any, read: Callable[[], Any]) -> Any:
    """``read()`` when ``key`` is present, ``default`` for documents written before the key existed."""
    return read() if key in obj else default


def _hop(value: Any, where: str) -> Tuple[int, str]:
    if not isinstance(value, list) or len(value) != 2:
        raise ParseError(f"{where} must be [rva, kind]")
    return _plain_int(value[0], where, U32), _plain_str(value[1], where)


def _pair(value: Any, where: str) -> Tuple[str, str]:
    if not isinstance(value, list) or len(value) != 2:
        raise ParseError(f"{where} must be [key, value]")
    return _plain_str(value[0], where), _plain_str(value[1], where)


def _resource(value: Any, where: str) -> ResourceSummary:
    obj = _dict(value, where)
    return ResourceSummary(
        type=_str(obj, "type", where), name=_str(obj, "name", where), language=_int(obj, "language", where, U16),
        rva=_int(obj, "rva", where, U32), size=_int(obj, "size", where, U32),
        entropy=_float(obj, "entropy", where, 0.0, 8.0), kind=_str(obj, "kind", where, 64),
    )


def _certificate(value: Any, where: str) -> CertificateSummary:
    if not isinstance(value, list) or len(value) != 4:
        raise ParseError(f"{where} must be [offset, length, revision, type]")
    return CertificateSummary(_plain_int(value[0], where, U32), _plain_int(value[1], where, U32),
                              _plain_int(value[2], where, U16), _plain_int(value[3], where, U16))


def _hex_digest(obj: Dict[str, Any], key: str, where: str, length: int) -> str:
    value = _str(obj, key, where, length)
    if value and (len(value) != length or any(char not in "0123456789abcdef" for char in value)):
        raise ParseError(f"{where}: {key!r} must be {length} lower-case hex digits or empty")
    return value


def _rich_entry(value: Any, where: str) -> RichEntry:
    if not isinstance(value, list) or len(value) != 3:
        raise ParseError(f"{where} must be [tool_id, version, count]")
    return RichEntry(_plain_int(value[0], where, U16), _plain_int(value[1], where, U16), _plain_int(value[2], where, U32))


def _rich(value: Any, where: str) -> Optional[RichSummary]:
    if value is None:
        return None
    obj = _dict(value, where)
    return RichSummary(
        offset=_int(obj, "offset", where, U32),
        key=_int(obj, "key", where, U32),
        computed_checksum=_int(obj, "computed_checksum", where, U32),
        checksum_valid=_bool(obj, "checksum_valid", where),
        richhash=_hex_digest(obj, "richhash", where, 32),
        entries=_items(obj, "entries", where, _rich_entry),
        padding_valid=_optional(obj, "padding_valid", True, lambda: _bool(obj, "padding_valid", where)),
    )


def _section(value: Any, where: str) -> SectionSummary:
    obj = _dict(value, where)
    return SectionSummary(
        index=_int(obj, "index", where, U16),
        name=_str(obj, "name", where),
        virtual_address=_int(obj, "virtual_address", where, U32),
        virtual_size=_int(obj, "virtual_size", where, U32),
        raw_offset=_int(obj, "raw_offset", where, U32),
        raw_size=_int(obj, "raw_size", where, U32),
        characteristics=_int(obj, "characteristics", where, U32),
        entropy=_float(obj, "entropy", where, 0.0, 8.0),
    )


def _detection(value: Any, where: str) -> Detection:
    obj = _dict(value, where)
    return Detection(
        name=_str(obj, "name", where),
        confidence=_float(obj, "confidence", where, 0.0, 1.0),
        evidence=_items(obj, "evidence", where, _plain_str, 256),
        category=_choice(obj, "category", where, CATEGORIES),
    )


def _anomaly(value: Any, where: str) -> Anomaly:
    obj = _dict(value, where)
    return Anomaly(
        name=_str(obj, "name", where),
        severity=_choice(obj, "severity", where, SEVERITIES),
        detail=_str(obj, "detail", where),
    )


def report_from_dict(value: Any) -> TriageReport:
    """Validate and convert the dict form back into a :class:`TriageReport`."""
    where = "report"
    obj = _dict(value, where)
    if obj.get("format") != REPORT_FORMAT:
        raise ParseError(f"{where}: not a {REPORT_FORMAT} document")
    schema = _int(obj, "schema", where, U32)
    if schema not in READABLE_SCHEMAS:
        raise ParseError(f"{where}: unsupported schema {schema} (this version reads schemas "
                         + ", ".join(str(item) for item in READABLE_SCHEMAS) + ")")

    def later(key: str, default: Any, read: Callable[[], Any]) -> Any:
        return _optional(obj, key, default, read)

    anomalies = _items(obj, "anomalies", where, _anomaly)
    # reports written before the flag existed: the reproducible_build finding says the same
    repro = any(item.name == "reproducible_build" for item in anomalies)

    return TriageReport(
        file_name=_str(obj, "file_name", where),
        file_size=_int(obj, "file_size", where),
        md5=_hex_digest(obj, "md5", where, 32),
        sha1=_hex_digest(obj, "sha1", where, 40),
        sha256=_hex_digest(obj, "sha256", where, 64),
        error=_str(obj, "error", where),
        pe32_plus=_bool(obj, "pe32_plus", where),
        machine=_int(obj, "machine", where, U16),
        characteristics=_int(obj, "characteristics", where, U16),
        subsystem=_int(obj, "subsystem", where, U16),
        dll_characteristics=_int(obj, "dll_characteristics", where, U16),
        image_base=_int(obj, "image_base", where),
        entry_point=_int(obj, "entry_point", where, U32),
        entry_section=_str(obj, "entry_section", where),
        size_of_image=_int(obj, "size_of_image", where, U32),
        timestamp=_int(obj, "timestamp", where, U32),
        linker_version=_str(obj, "linker_version", where, 16),
        checksum_stored=_int(obj, "checksum_stored", where, U32),
        checksum_computed=_optional_int(obj, "checksum_computed", where, U32),
        imphash=_hex_digest(obj, "imphash", where, 32),
        import_dlls=_int(obj, "import_dlls", where),
        import_functions=_int(obj, "import_functions", where),
        dotnet=_bool(obj, "dotnet", where),
        pdb_path=_str(obj, "pdb_path", where),
        overlay_offset=_optional_int(obj, "overlay_offset", where),
        overlay_size=_int(obj, "overlay_size", where),
        tls_callbacks=_items(obj, "tls_callbacks", where, _plain_int, 4096),
        rich=_rich(_get(obj, "rich", where), f"{where}.rich"),
        sections=_items(obj, "sections", where, _section),
        detections=_items(obj, "detections", where, _detection),
        anomalies=anomalies,
        score=_int(obj, "score", where, 100),
        warnings=_items(obj, "warnings", where, _plain_str),
        schema=REPORT_SCHEMA,
        triaged_at=later("triaged_at", 0, lambda: _int(obj, "triaged_at", where)),
        tool_version=later("tool_version", "", lambda: _str(obj, "tool_version", where, 64)),
        entropy_threshold=later("entropy_threshold", 7.2, lambda: _float(obj, "entropy_threshold", where, 0.0, 8.0)),
        user_signatures=later("user_signatures", "", lambda: _str(obj, "user_signatures", where)),
        file_entropy=later("file_entropy", 0.0, lambda: _float(obj, "file_entropy", where, 0.0, 8.0)),
        entry_hops=later("entry_hops", (), lambda: _items(obj, "entry_hops", where, _hop, 16)),
        delay_import_dlls=later("delay_import_dlls", 0, lambda: _int(obj, "delay_import_dlls", where)),
        delay_import_functions=later("delay_import_functions", 0, lambda: _int(obj, "delay_import_functions", where)),
        clr_flags=later("clr_flags", 0, lambda: _int(obj, "clr_flags", where, U32)),
        clr_runtime=later("clr_runtime", "", lambda: _str(obj, "clr_runtime", where, 16)),
        clr_metadata_version=later("clr_metadata_version", "", lambda: _str(obj, "clr_metadata_version", where, 256)),
        clr_problem=later("clr_problem", "", lambda: _str(obj, "clr_problem", where)),
        export_name=later("export_name", "", lambda: _str(obj, "export_name", where)),
        export_count=later("export_count", 0, lambda: _int(obj, "export_count", where)),
        export_forwarded=later("export_forwarded", 0, lambda: _int(obj, "export_forwarded", where)),
        overlay_type=later("overlay_type", "", lambda: _str(obj, "overlay_type", where)),
        version_info=later("version_info", (), lambda: _items(obj, "version_info", where, _pair, 256)),
        manifest_level=later("manifest_level", "", lambda: _str(obj, "manifest_level", where, 64)),
        resources=later("resources", (), lambda: _items(obj, "resources", where, _resource, 4096)),
        resource_count=later("resource_count", 0, lambda: _int(obj, "resource_count", where)),
        certificates=later("certificates", (), lambda: _items(obj, "certificates", where, _certificate, 64)),
        reproducible_build=later("reproducible_build", repro, lambda: _bool(obj, "reproducible_build", where)),
        overlay_unexplained=later("overlay_unexplained", None,
                                  lambda: _optional_int(obj, "overlay_unexplained", where)),
        overlay_explained=later("overlay_explained", (),
                                lambda: _items(obj, "overlay_explained", where, _plain_str, 16)),
        imports_truncated=later("imports_truncated", False, lambda: _bool(obj, "imports_truncated", where)),
        delay_imports_truncated=later("delay_imports_truncated", False,
                                      lambda: _bool(obj, "delay_imports_truncated", where)),
        exports_truncated=later("exports_truncated", False, lambda: _bool(obj, "exports_truncated", where)),
        resources_truncated=later("resources_truncated", False, lambda: _bool(obj, "resources_truncated", where)),
        version_info_truncated=later("version_info_truncated", False,
                                     lambda: _bool(obj, "version_info_truncated", where)),
        user_content_unchecked=later("user_content_unchecked", 0,
                                     lambda: _int(obj, "user_content_unchecked", where, U32)),
    )


def report_from_json(text: Union[str, bytes, bytearray]) -> TriageReport:
    return report_from_dict(_load(text))


def state_from_json(text: Union[str, bytes, bytearray]) -> TriageState:
    """Parse stored state; raises :class:`ParseError` for anything malformed or from a newer version."""
    where = "state"
    obj = _dict(_load(text), where)
    if obj.get("format") != STATE_FORMAT:
        raise ParseError(f"{where}: not a {STATE_FORMAT} document")
    version = _int(obj, "version", where, U32)
    if version not in READABLE_STATE_VERSIONS:
        raise ParseError(f"{where}: unsupported version {version} (this version reads versions "
                         + ", ".join(str(item) for item in READABLE_STATE_VERSIONS) + ")")
    return TriageState(
        report=report_from_dict(_get(obj, "report", where)),
        comments=_items(obj, "comments", where, _plain_int),
        functions=_items(obj, "functions", where, _plain_int),
        symbols=_optional(obj, "symbols", (), lambda: _items(obj, "symbols", where, _plain_int)),
        tags=_optional(obj, "tags", (), lambda: _items(obj, "tags", where, _plain_int)),
    )
