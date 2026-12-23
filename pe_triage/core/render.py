"""Markdown and plain-text renderings of a :class:`~.report.TriageReport`.

Everything that comes from the analysed file (section names, DLL names, PDB
paths, file names, version strings, resource names) is escaped: control
characters are shown as ``\\xNN``, Markdown punctuation is backslash-escaped
and ``&``, ``<`` and ``>`` become HTML entities, so a crafted name cannot
inject markup into the report.

When a :class:`ViewContext` is given (the Binary Ninja view the report is
shown for), addresses are shown as addresses of that view (which follow a
rebase), Markdown addresses become ``binaryninja://`` links that navigate
there, function names are shown next to TLS callbacks, and the annotations
of the last run are listed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, List, Mapping, Optional, Sequence, Tuple

from .anomalies import SCORE_FORMULA
from .report import TriageReport
from .signatures import (
    CONTENT_SEARCH_BUDGET,
    MAX_MARKER_SCAN,
    CATEGORY_BUNDLER,
    CATEGORY_COMPILER,
    CATEGORY_INSTALLER,
    CATEGORY_PACKER,
    CATEGORY_PROTECTOR,
    CATEGORY_TOOL,
    CATEGORY_USER,
)
from .timefmt import format_timestamp

__all__ = [
    "POSSIBLE_BELOW",
    "CONFIDENCE_NOTE",
    "ViewContext",
    "md_escape",
    "plain_escape",
    "render_markdown",
    "render_text",
    "summary_line",
    "limit_notes",
    "imphash_note",
    "limit_messages",
]

_MARKDOWN_PUNCTUATION = frozenset("\\`*_{}[]()#+-.!|~:\"'$%,/;=?@^")
_HTML: Mapping[str, str] = MappingProxyType({"&": "&amp;", "<": "&lt;", ">": "&gt;"})
#: Detections below this confidence are labelled "possible".
POSSIBLE_BELOW = 0.5
CONFIDENCE_NOTE = ("Confidence values are fixed signature weights for ranking (combined as 1 - prod(1 - c)), "
                   "not measured probabilities; values below 0.50 are hints.")
#: Shown under the version information when strings, blocks or long values were left out.
VERSION_TRUNCATED_NOTE = ("The version information is incomplete: strings, blocks or long values beyond the "
                          "parser limits were left out.")
_SUMMARY_ORDER: Tuple[Tuple[str, str], ...] = (
    (CATEGORY_PACKER, "packer"), (CATEGORY_PROTECTOR, "protector"), (CATEGORY_COMPILER, "compiler"),
    (CATEGORY_INSTALLER, "installer"), (CATEGORY_BUNDLER, "bundler"), (CATEGORY_TOOL, "tool"),
    (CATEGORY_USER, "user signature"),
)
_VERSION_KEYS = ("CompanyName", "FileDescription", "FileVersion", "ProductName", "ProductVersion", "InternalName",
                 "OriginalFilename", "LegalCopyright", "Comments")


@dataclass(frozen=True)
class ViewContext:
    """How the report relates to a Binary Ninja view.

    ``image_base`` is the view's image base (so rebased views get the right
    addresses), ``names`` maps view addresses to function or symbol names,
    and ``comments``/``functions``/``symbols``/``tags`` are the view
    addresses the last run annotated.
    """

    image_base: int
    names: Mapping[int, str] = field(default_factory=dict)
    comments: Tuple[int, ...] = ()
    functions: Tuple[int, ...] = ()
    symbols: Tuple[int, ...] = ()
    tags: Tuple[int, ...] = ()
    links: bool = True


def plain_escape(text: str) -> str:
    """``text`` with control characters (C0, DEL, C1) replaced by ``\\xNN`` escapes."""
    out = []
    for char in str(text):
        code = ord(char)
        if code < 0x20 or 0x7F <= code < 0xA0:
            out.append(f"\\x{code:02x}")
        else:
            out.append(char)
    return "".join(out)


def md_escape(text: str) -> str:
    """``text`` made safe for Markdown tables and paragraphs."""
    out = []
    for char in str(text):
        code = ord(char)
        if code < 0x20 or 0x7F <= code < 0xA0:
            out.append(f"\\\\x{code:02x}")
        elif char in _HTML:
            out.append(_HTML[char])
        elif char in _MARKDOWN_PUNCTUATION:
            out.append("\\" + char)
        else:
            out.append(char)
    return "".join(out)


def _hex(value: int) -> str:
    return f"{value:#x}"


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> List[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return lines


def _detection_text(item, with_confidence: bool) -> str:
    name = plain_escape(item.name)
    possible = item.confidence < POSSIBLE_BELOW
    if with_confidence:
        return f"{name} ({'possible, ' if possible else ''}{item.confidence:.2f})"
    return f"{name} (possible)" if possible else name


def summary_line(report: TriageReport) -> str:
    """One line for logs and comments, e.g. ``anomaly score 45/100; packer: UPX (0.95); compiler: MSVC``."""
    if not report.ok:
        return f"not a PE image: {plain_escape(report.error)}"
    parts = [f"anomaly score {report.score}/100"]
    for category, label in _SUMMARY_ORDER:
        items = [item for item in report.detections if item.category == category]
        if not items:
            continue
        ranked = category in (CATEGORY_PACKER, CATEGORY_PROTECTOR, CATEGORY_USER)
        shown = items if ranked else items[:3]
        parts.append(f"{label}: " + ", ".join(_detection_text(item, ranked) for item in shown))
    if report.tls_callbacks:
        parts.append(f"{len(report.tls_callbacks)} TLS callback(s)")
    return "; ".join(parts)


class _Addresses:
    """Formats virtual addresses for the report (view addresses and links when a view is known)."""

    def __init__(self, report: TriageReport, view: Optional[ViewContext], markdown: bool) -> None:
        self.report = report
        self.view = view
        self.markdown = markdown

    def va(self, va: int) -> str:
        if self.view is None:
            return _hex(va)
        address = va - self.report.image_base + self.view.image_base
        if self.markdown and self.view.links and address >= 0:
            return f"[{_hex(address)}](binaryninja://?expr={_hex(address)})"
        return _hex(address)

    def rva(self, rva: int) -> str:
        return self.va(self.report.image_base + rva)

    def view_address(self, va: int) -> Optional[int]:
        return None if self.view is None else va - self.report.image_base + self.view.image_base


def _section_of(report: TriageReport, rva: int) -> str:
    for section in report.sections:
        if section.virtual_address <= rva < section.virtual_address + max(section.virtual_size, section.raw_size, 1):
            return section.name
    return ""


def _overview(report: TriageReport, escape: Callable[[str], str], where: _Addresses) -> List[List[str]]:
    rows = [
        ["File", escape(report.file_name or "(unnamed)")],
        ["Size", f"{report.file_size:,} bytes"],
        ["MD5", report.md5],
        ["SHA-1", report.sha1],
        ["SHA-256", report.sha256],
    ]
    if not report.ok:
        rows.append(["Error", escape(report.error)])
        return rows
    entry = f"VA {where.va(report.entry_va)} (RVA {_hex(report.entry_point)}"
    entry += f" in {escape(report.entry_section)})" if report.entry_section else ")"
    if report.entry_hops:
        target, kind = report.entry_hops[-1]
        section = _section_of(report, target)
        entry += (f"; jumps to VA {where.rva(target)} (RVA {_hex(target)}" + (f" in {escape(section)}" if section else "")
                  + f") through {len(report.entry_hops)} transfer(s): "
                  + ", ".join(escape(item) for _, item in report.entry_hops))
    checksum = f"stored {_hex(report.checksum_stored)}"
    if report.checksum_computed is not None:
        checksum += f", computed {_hex(report.checksum_computed)}"
    overlay = _overlay_text(report, escape)
    imports = (f"{_at_least(report.imports_truncated)}{report.import_functions} function(s) from "
               f"{report.import_dlls} DLL(s)")
    if report.delay_import_dlls or report.delay_imports_truncated:
        imports += (f"; {_at_least(report.delay_imports_truncated)}{report.delay_import_functions} delay-loaded from "
                    f"{report.delay_import_dlls} DLL(s)")
    rows += [
        ["Format", _format_line(report)],
        ["Characteristics", ", ".join(report.file_flags) or "none"],
        ["DllCharacteristics", ", ".join(report.dll_flags) or "none"],
        ["Image base", _hex(report.image_base)],
        ["Entry point", entry],
        ["Timestamp", report.timestamp_text],
        ["Linker version", escape(report.linker_version)],  # a stored report can hold any short string
        ["Checksum", checksum],
        ["Imports", imports],
        ["Imphash", (report.imphash or "(no imports)") + (f" ({imphash_note(report)})" if imphash_note(report) else "")],
    ]
    if report.export_name or report.export_count:
        exports = f"{_at_least(report.exports_truncated)}{report.export_count} function(s)"
        if report.export_name:
            exports = f"{escape(report.export_name)}: " + exports
        if report.export_forwarded:
            exports += f", {report.export_forwarded} forwarded"
        rows.append(["Exports", exports])
    if report.dotnet:
        rows.append([".NET", f"runtime {escape(report.clr_runtime)}, metadata {escape(report.clr_metadata_version)}, "
                             f"flags {', '.join(report.clr_flag_names) or 'none'}"])
    elif report.clr_problem:
        rows.append([".NET", f"invalid CLR header: {escape(report.clr_problem)}"])
    if report.manifest_level:
        rows.append(["Requested execution level", escape(report.manifest_level)])
    if report.certificates:
        rows.append(["Certificates", "; ".join(f"{item.length} bytes at {_hex(item.offset)} (revision "
                                               f"{item.revision:#06x}, type {item.certificate_type})"
                                               for item in report.certificates)])
    rows += [
        ["PDB path", escape(report.pdb_path) if report.pdb_path else "(none)"],
        ["Overlay", overlay],
        ["File entropy", f"{report.file_entropy:.3f}"],
        ["Anomaly score", f"{report.score} / 100"],
    ]
    return rows


def limit_notes(report: TriageReport) -> List[str]:
    """Sentences for the report header about searches a limit cut short (empty when none was)."""
    notes = []
    if report.ok and report.file_size > MAX_MARKER_SCAN:
        notes.append(f"Content markers and user content signatures were searched in the first "
                     f"{MAX_MARKER_SCAN // (1024 * 1024)} MiB of the {report.file_size:,}-byte file only.")
    if report.user_content_unchecked:
        notes.append(f"{report.user_content_unchecked} user content signature(s) were not checked: the content "
                     f"search budget ({CONTENT_SEARCH_BUDGET // (1024 ** 3)} GiB searched) was used up.")
    return notes


def imphash_note(report: TriageReport) -> str:
    """Why the imphash is incomplete ("" when it is not): it covers only the imports the parser read."""
    if report.imphash and report.imports_truncated:
        return "incomplete: computed from the imports read before the parser limits; tools that read more differ"
    return ""


def limit_messages(report: TriageReport) -> List[str]:
    """Every search or hash of ``report`` that a limit left incomplete, as sentences (the log and folder triage)."""
    notes = limit_notes(report)
    if imphash_note(report):
        notes.append(f"The imphash is {imphash_note(report)}.")
    return notes


def _at_least(truncated: bool) -> str:
    """``"at least "`` for a count a parser cap cut short."""
    return "at least " if truncated else ""


def _overlay_text(report: TriageReport, escape: Callable[[str], str]) -> str:
    """The overlay row: its size, and what the bytes are (the same accounting as the overlay finding)."""
    if report.overlay_offset is None:
        return "none"
    text = f"{report.overlay_size:,} bytes at {_hex(report.overlay_offset)}"
    kind = f" ({escape(report.overlay_type)})" if report.overlay_type else ""
    explained = " and ".join(escape(item) for item in report.overlay_explained)
    if report.overlay_unexplained is None or not explained:
        return text + kind  # older reports do not record the breakdown
    if report.overlay_unexplained == 0:
        return f"{text} ({explained} only; no appended data)"
    return f"{text}: {report.overlay_unexplained:,} bytes of appended data{kind} besides {explained}"


def _format_line(report: TriageReport) -> str:
    kind = "DLL" if report.is_dll else "executable"
    flavour = "PE32+" if report.pe32_plus else "PE32"
    extra = ", .NET" if report.dotnet else ""
    return f"{flavour} {kind} for {report.machine_name}, {report.subsystem_name}{extra}"


def _context_line(report: TriageReport, escape: Callable[[str], str]) -> str:
    parts = []
    if report.triaged_at:
        parts.append(f"Triaged {format_timestamp(report.triaged_at).split(' (', 1)[-1].rstrip(')')}")
    if report.tool_version:
        parts.append(f"PE Triage {escape(report.tool_version)}")
    parts.append(f"entropy threshold {report.entropy_threshold:.2f}")
    if report.user_signatures:
        parts.append(escape(report.user_signatures))
    return "; ".join(parts) + "."


def _tls_rows(report: TriageReport, where: _Addresses, escape: Callable[[str], str]) -> List[str]:
    lines = []
    names = where.view.names if where.view is not None else {}
    for index, value in enumerate(report.tls_callbacks):
        rva = value - report.image_base
        section = _section_of(report, rva) if 0 <= rva <= 0xFFFFFFFF else ""
        text = f"{index}: VA {where.va(value)}"
        if section:
            text += f" in {escape(section)}"
        address = where.view_address(value)
        if address is not None and address in names:
            text += f", {escape(names[address])}"
        lines.append(text)
    return lines


def _applied(view: ViewContext, where: _Addresses) -> List[str]:
    def show(addresses: Sequence[int]) -> str:
        return ", ".join(f"[{_hex(a)}](binaryninja://?expr={_hex(a)})" if where.markdown and view.links else _hex(a)
                         for a in addresses[:16]) + (", ..." if len(addresses) > 16 else "")

    lines = []
    for label, addresses in (("Comments", view.comments), ("Functions created", view.functions),
                             ("Names defined", view.symbols), ("Tags", view.tags)):
        lines.append(f"{label}: {show(addresses) if addresses else 'none'}")
    return lines


def render_markdown(report: TriageReport, view: Optional[ViewContext] = None) -> str:
    """The full report as Markdown (Binary Ninja's report viewer renders it)."""
    where = _Addresses(report, view, True)
    lines: List[str] = [f"# PE Triage: {md_escape(report.file_name or 'unnamed file')}", "",
                        _context_line(report, md_escape), ""]
    for note in limit_notes(report):
        lines += [md_escape(note), ""]
    lines += _table(["Property", "Value"], _overview(report, md_escape, where))
    if not report.ok:
        return "\n".join(lines) + "\n"
    lines += ["", "## Detections", ""]
    if report.detections:
        lines += _table(
            ["Name", "Category", "Confidence", "Evidence"],
            [[md_escape(item.name), item.category,
              f"{item.confidence:.2f}" + (" (possible)" if item.confidence < POSSIBLE_BELOW else ""),
              "; ".join(md_escape(text) for text in item.evidence)] for item in report.detections],
        )
        lines += ["", CONFIDENCE_NOTE]
    else:
        lines.append("No packer, protector, compiler, installer, bundler or user signature matched.")
    lines += ["", "## Anomalies", ""]
    if report.anomalies:
        lines += _table(
            ["Severity", "Check", "Detail"],
            [[item.severity, md_escape(item.name), md_escape(item.detail)] for item in report.anomalies],
        )
        lines += ["", f"Anomaly score: {SCORE_FORMULA}. It ranks files for review; it is not a malware verdict."]
    else:
        lines.append("No anomalies found.")
    lines += ["", "## Sections", ""]
    lines += _table(
        ["#", "Name", "Virtual address", "Virtual size", "Raw offset", "Raw size", "Flags", "Entropy"],
        [[str(item.index), md_escape(item.name), where.rva(item.virtual_address), _hex(item.virtual_size),
          _hex(item.raw_offset), _hex(item.raw_size), item.flags, f"{item.entropy:.3f}"] for item in report.sections],
    )
    if report.version_info:
        lines += ["", "## Version information", ""]
        lines += _table(["Key", "Value"], [[md_escape(key), md_escape(value)] for key, value in report.version_info])
        if report.version_info_truncated:
            lines += ["", VERSION_TRUNCATED_NOTE]
    if report.resources:
        lines += ["", "## Resources", ""]
        shown = len(report.resources)
        if report.resource_count > shown or report.resources_truncated:
            lines += [f"The {shown} largest of {_at_least(report.resources_truncated)}{report.resource_count} resources.",
                      ""]
        lines += _table(
            ["Type", "Name", "Language", "Address", "Size", "Entropy", "Note"],
            [[md_escape(item.type), md_escape(item.name), str(item.language), where.rva(item.rva), f"{item.size:,}",
              f"{item.entropy:.3f}", md_escape(item.kind)] for item in report.resources],
        )
    lines += ["", "## Rich header", ""]
    rich = report.rich
    if rich is None:
        lines.append("No Rich header.")
    else:
        state = "valid" if rich.checksum_valid else f"invalid (computed {_hex(rich.computed_checksum)})"
        padding = "" if rich.padding_valid else " The padding after DanS is not zero (edited by hand)."
        lines.append(f"At offset {_hex(rich.offset)}, key {_hex(rich.key)}, checksum {state}, "
                     f"Rich header hash {rich.richhash}.{padding}")
        lines.append("")
        lines += _table(
            ["Product id", "Build", "Count"],
            [[_hex(entry.tool_id), str(entry.version), str(entry.count)] for entry in rich.entries],
        )
    lines += ["", "## TLS callbacks", ""]
    if report.tls_callbacks:
        lines += [f"- {text}" for text in _tls_rows(report, where, md_escape)]
    else:
        lines.append("None.")
    if view is not None:
        lines += ["", "## Annotations applied", ""]
        lines += [f"- {text}" for text in _applied(view, where)]
    if report.warnings:
        lines += ["", "## Parser warnings", ""]
        lines += [f"- {md_escape(text)}" for text in report.warnings]
    return "\n".join(lines) + "\n"


def render_text(report: TriageReport, view: Optional[ViewContext] = None) -> str:
    """Plain-text version of the report (for logs and headless use)."""
    where = _Addresses(report, view, False)
    lines: List[str] = [f"PE Triage: {plain_escape(report.file_name or 'unnamed file')}",
                        f"  {_context_line(report, plain_escape)}"]
    lines += [f"  {plain_escape(note)}" for note in limit_notes(report)]
    for key, value in _overview(report, plain_escape, where):
        lines.append(f"  {key}: {value}")
    if not report.ok:
        return "\n".join(lines) + "\n"
    lines.append("Detections:")
    if report.detections:
        for item in report.detections:
            lines.append(f"  {plain_escape(item.name)} [{item.category}] {item.confidence:.2f}"
                         + (" (possible)" if item.confidence < POSSIBLE_BELOW else "") + ": "
                         + "; ".join(plain_escape(text) for text in item.evidence))
        lines.append(f"  ({CONFIDENCE_NOTE})")
    else:
        lines.append("  none")
    lines.append("Anomalies:")
    if report.anomalies:
        for item in report.anomalies:
            lines.append(f"  [{item.severity}] {plain_escape(item.name)}: {plain_escape(item.detail)}")
        lines.append(f"  (anomaly score: {SCORE_FORMULA})")
    else:
        lines.append("  none")
    lines.append("Sections:")
    for item in report.sections:
        lines.append(f"  #{item.index} {plain_escape(item.name)} va {where.rva(item.virtual_address)} "
                     f"vsize {_hex(item.virtual_size)} raw {_hex(item.raw_offset)}+{_hex(item.raw_size)} "
                     f"{item.flags} entropy {item.entropy:.3f}")
    for key, value in report.version_info:
        if key in _VERSION_KEYS:
            lines.append(f"Version information: {plain_escape(key)} = {plain_escape(value)}")
    if report.version_info and report.version_info_truncated:
        lines.append(f"Version information: {VERSION_TRUNCATED_NOTE}")
    for item in report.resources:
        if item.kind:
            lines.append(f"Resource {plain_escape(item.type)}/{plain_escape(item.name)}/{item.language}: "
                         f"{item.size} bytes, {plain_escape(item.kind)}")
    if report.rich is not None:
        lines.append(f"Rich header: key {_hex(report.rich.key)}, checksum "
                     f"{'valid' if report.rich.checksum_valid else 'invalid'}, {len(report.rich.entries)} entries")
        for entry in report.rich.entries:
            lines.append(f"  product id {_hex(entry.tool_id)} build {entry.version} x{entry.count}")
    if report.tls_callbacks:
        lines.append("TLS callbacks: " + "; ".join(_tls_rows(report, where, plain_escape)))
    if view is not None:
        lines += [f"Annotations applied: {text}" for text in _applied(view, where)]
    for text in report.warnings:
        lines.append(f"Warning: {plain_escape(text)}")
    return "\n".join(lines) + "\n"
