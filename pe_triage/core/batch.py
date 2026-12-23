"""The summary of a folder triage run and its Markdown, text, CSV and JSON forms.

The plugin's folder command triages every PE file below a folder; this
module holds the result (:class:`BatchResult`) and renders it.  Names come
from the file system and the files, so they are escaped for Markdown and
text, and CSV cells that a spreadsheet would read as a formula (starting
with ``=``, ``+``, ``-``, ``@``, a tab or a carriage return) are prefixed
with an apostrophe.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Tuple

from .render import limit_messages, md_escape, plain_escape
from .report import TriageReport

__all__ = [
    "BATCH_FORMAT",
    "BATCH_SCHEMA",
    "CSV_COLUMNS",
    "BatchResult",
    "batch_to_csv",
    "batch_to_dict",
    "batch_to_json",
    "batch_to_markdown",
    "batch_to_text",
    "export_kind",
    "render_batch",
]

BATCH_FORMAT = "pe-triage-batch"
BATCH_SCHEMA = 1
#: Detections and anomalies named per file in the Markdown and text tables.
SHOWN = 4
CSV_COLUMNS: Tuple[str, ...] = (
    "score", "file", "status", "detections", "anomalies", "file_size", "md5", "sha1", "sha256", "imphash",
)
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
_EXPORT_KINDS: Tuple[Tuple[str, str], ...] = (
    (".csv", "csv"), (".json", "json"), (".md", "markdown"), (".markdown", "markdown"),
)


@dataclass(frozen=True)
class BatchResult:
    """One folder triage run.

    ``rows`` are ``(path relative to the folder, report)``, ``skipped`` are
    ``(path, reason)``; ``cancelled`` is set when the run was cancelled and
    ``failure`` names the error that stopped it early (both keep the rows
    triaged until then).
    """

    folder: str
    rows: Tuple[Tuple[str, TriageReport], ...] = ()
    skipped: Tuple[Tuple[str, str], ...] = ()
    signature_status: str = ""
    cancelled: bool = False
    failure: str = ""
    triaged_at: int = 0
    tool_version: str = ""
    #: Files after the first skipped one beyond the file limit (counted, not examined; a lower bound).
    not_examined: int = 0
    #: Files that do not start with MZ and were ignored as not PE files.
    not_pe: int = 0

    @property
    def ranked(self) -> Tuple[Tuple[str, TriageReport], ...]:
        """Rows by descending anomaly score, then by path."""
        return tuple(sorted(self.rows, key=lambda item: (-item[1].score, item[0].lower(), item[0])))

    def status(self, escape: Callable[[str], str] = plain_escape) -> str:
        """How the run ended (``escape`` is applied to the error text)."""
        text = f"{len(self.rows)} PE file(s), sorted by anomaly score; {len(self.skipped)} file(s) skipped."
        if self.cancelled:
            text += " The run was cancelled; the table lists the files triaged until then."
        if self.failure:
            text += f" The run stopped early ({escape(self.failure)}); the table lists the files triaged until then."
        if self.not_examined:
            text += f" At least {self.not_examined} further file(s) were not examined (beyond the file limit)."
        if self.not_pe:
            text += f" {self.not_pe} file(s) without an MZ header were ignored (not PE files)."
        unchecked = sum(1 for _, report in self.rows if report.user_content_unchecked)
        if unchecked:
            text += (f" {unchecked} file(s) had user content signatures left unchecked (the content search budget "
                     "was used up).")
        limited = sum(1 for _, report in self.rows if limit_messages(report))
        if limited:
            text += f" {limited} file(s) were triaged only in part because a limit was reached; see their notes."
        return text


def _detections(report: TriageReport, limit: int = SHOWN) -> str:
    if not report.ok:
        return report.error
    return ", ".join(item.name for item in report.detections[:limit])


def _anomalies(report: TriageReport, limit: int = SHOWN) -> str:
    return ", ".join(item.name for item in report.anomalies[:limit])


def batch_to_markdown(result: BatchResult) -> str:
    """The summary as a Markdown document (also what the report tab shows)."""
    header = ["Score", "File", "Detections", "Top anomalies", "SHA-256"]
    lines = [f"# PE Triage of {md_escape(result.folder)}", "", result.status(md_escape), ""]
    if result.signature_status:
        lines += [f"User signatures: {md_escape(result.signature_status)}", ""]
    lines += ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for relative, report in result.ranked:
        lines.append(f"| {report.score} | {md_escape(relative)} | {md_escape(_detections(report))} | "
                     f"{md_escape(_anomalies(report))} | {report.sha256} |")
    for relative, reason in result.skipped:
        lines.append(f"| - | {md_escape(relative)} | skipped: {md_escape(reason)} |  |  |")
    notes = [(relative, note) for relative, report in result.ranked for note in limit_messages(report)]
    if notes:
        lines += ["", "Notes (a limit of PE Triage was reached):", ""]
        lines += [f"- {md_escape(relative)}: {md_escape(note)}" for relative, note in notes]
    return "\n".join(lines) + "\n"


def batch_to_text(result: BatchResult) -> str:
    """The summary as plain text (for the log and headless runs)."""
    lines = [f"PE Triage of {plain_escape(result.folder)}", f"  {result.status()}"]
    if result.signature_status:
        lines.append(f"  User signatures: {plain_escape(result.signature_status)}")
    for relative, report in result.ranked:
        lines.append(f"  {report.score:3} {plain_escape(relative)}: {plain_escape(_detections(report))}")
        lines += [f"      note: {plain_escape(note)}" for note in limit_messages(report)]
    for relative, reason in result.skipped:
        lines.append(f"    - {plain_escape(relative)}: skipped ({plain_escape(reason)})")
    return "\n".join(lines) + "\n"


def _cell(value: object) -> str:
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


class _RowWriter:
    """``csv.writer`` that always quotes a row holding a carriage return or line feed.

    With ``lineterminator="\\n"``, Python 3.10's minimal quoting only quotes the line terminator's own
    characters, so a bare ``\\r`` in a field (a file name may hold one) is written unquoted and the CSV
    no longer reads back. Python 3.11+ quotes it; quoting such rows in full gives the same, valid CSV on
    every version.
    """

    def __init__(self, stream: io.StringIO) -> None:
        self._minimal = csv.writer(stream, lineterminator="\n")
        self._quoted = csv.writer(stream, lineterminator="\n", quoting=csv.QUOTE_ALL)

    def writerow(self, row: List[object]) -> None:
        breaks = any("\r" in text or "\n" in text for text in map(str, row))
        (self._quoted if breaks else self._minimal).writerow(row)


def batch_to_csv(result: BatchResult) -> str:
    """One row per triaged or skipped file (all detections and anomalies, ``;``-separated)."""
    stream = io.StringIO(newline="")
    writer = _RowWriter(stream)
    writer.writerow(list(CSV_COLUMNS))
    for relative, report in result.ranked:
        detections = "; ".join(f"{item.name} ({item.category}, {item.confidence:.2f})" for item in report.detections)
        anomalies = "; ".join(f"{item.name} ({item.severity})" for item in report.anomalies)
        status = "; ".join(["ok"] + limit_messages(report)) if report.ok else f"not a PE image: {report.error}"
        writer.writerow([report.score] + [_cell(value) for value in (
            relative, status, detections, anomalies)] + [report.file_size, report.md5, report.sha1, report.sha256,
                                                         report.imphash])
    for relative, reason in result.skipped:
        if result.not_examined and reason.startswith("not examined:"):
            reason += f"; at least {result.not_examined} further file(s) were not examined"
        writer.writerow(["", _cell(relative), _cell(f"skipped: {reason}"), "", "", "", "", "", "", ""])
    return stream.getvalue()


def batch_to_dict(result: BatchResult) -> Dict[str, Any]:
    """JSON-compatible dict of the summary."""
    files: List[Dict[str, Any]] = []
    for relative, report in result.ranked:
        files.append({
            "path": relative,
            "file_size": report.file_size,
            "md5": report.md5,
            "sha1": report.sha1,
            "sha256": report.sha256,
            "error": report.error,
            "score": report.score,
            "imphash": report.imphash,
            "detections": [{"name": item.name, "category": item.category, "confidence": item.confidence}
                           for item in report.detections],
            "anomalies": [{"name": item.name, "severity": item.severity} for item in report.anomalies],
            "user_content_unchecked": report.user_content_unchecked,
            "imports_truncated": report.imports_truncated,
            "notes": limit_messages(report),
        })
    return {
        "format": BATCH_FORMAT,
        "schema": BATCH_SCHEMA,
        "folder": result.folder,
        "triaged_at": result.triaged_at,
        "tool_version": result.tool_version,
        "user_signatures": result.signature_status,
        "cancelled": result.cancelled,
        "failure": result.failure,
        "files": files,
        "skipped": [{"path": relative, "reason": reason} for relative, reason in result.skipped],
        "not_examined": result.not_examined,
        "not_pe": result.not_pe,
    }


def batch_to_json(result: BatchResult) -> str:
    """Deterministic, pretty-printed JSON text of the summary."""
    return json.dumps(batch_to_dict(result), sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def export_kind(path: str) -> str:
    """``csv``, ``json`` or ``markdown`` for a file name, by its extension (CSV for any other extension)."""
    lower = path.lower()
    for extension, kind in _EXPORT_KINDS:
        if lower.endswith(extension):
            return kind
    return "csv"


def render_batch(result: BatchResult, kind: str) -> str:
    """The summary in ``kind`` (``csv``, ``json`` or ``markdown``)."""
    if kind == "json":
        return batch_to_json(result)
    if kind == "markdown":
        return batch_to_markdown(result)
    return batch_to_csv(result)
