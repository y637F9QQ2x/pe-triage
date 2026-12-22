"""Binary Ninja glue.

This module and ``plugin.py`` are the only places that import
``binaryninja``.  The adapter reads the file behind a view (its raw parent
view), hands the bytes to :func:`pe_triage.core.report.triage`, and applies
the results back: comments and ``PE Triage`` tags at the entry point, the
code it jumps to and the TLS callbacks, tags at high-entropy sections and
suspicious resources, functions and names for TLS callbacks, and the report
stored in the database metadata.
"""

from __future__ import annotations

import contextlib
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import binaryninja
from binaryninja import Symbol, SymbolType

from . import __version__
from .core.annotate import (
    entry_point_comment,
    entry_target_comment,
    merge_comment,
    strip_comment,
    tls_callback_comment,
    tls_callback_name,
)
from .core.anomalies import DEFAULT_ENTROPY_THRESHOLD
from .core.errors import ParseError
from .core.render import ViewContext, imphash_note, limit_notes, render_markdown, render_text, summary_line
from .core.report import TriageReport, triage
from .core.serialize import TriageState, state_from_json, state_to_json
from .core.userdb import MAX_DATABASE_BYTES, UserDatabase, parse_user_database

__all__ = [
    "LOGGER_NAME",
    "STATE_KEY",
    "PE_VIEW_TYPE",
    "TAG_TYPE",
    "TAG_ICON",
    "DEFAULT_MAX_BYTES",
    "TriageInputError",
    "AnnotateOptions",
    "ApplyResult",
    "ClearResult",
    "log",
    "raw_view",
    "file_name",
    "read_file_bytes",
    "looks_like_pe",
    "is_pe_view",
    "view_address",
    "apply_report",
    "run_triage",
    "has_state",
    "load_state",
    "load_state_detail",
    "save_state",
    "clear_annotations",
    "view_context",
    "show_report",
    "load_user_signatures",
]

LOGGER_NAME = "PE Triage"
STATE_KEY = "pe_triage.state"
PE_VIEW_TYPE = "PE"
TAG_TYPE = "PE Triage"
TAG_ICON = "\U0001F50E"
DEFAULT_MAX_BYTES = 256 * 1024 * 1024
MIB = 1024 * 1024
SIZE_SETTING = "Settings > PE Triage > Maximum file size (MiB)"

Progress = Callable[[str], None]

_SIGNATURE_CACHE: Dict[Tuple[str, int, int], UserDatabase] = {}


class TriageInputError(Exception):
    """The view's file data cannot be triaged (missing, too large or unreadable)."""


def log(level: str, message: str) -> None:
    """Log through Binary Ninja under the PE Triage logger name."""
    writer = {
        "debug": binaryninja.log_debug,
        "info": binaryninja.log_info,
        "warn": binaryninja.log_warn,
        "error": binaryninja.log_error,
    }.get(level, binaryninja.log_info)
    writer(message, LOGGER_NAME)


# ---------------------------------------------------------------------------
# reading the file behind a view
# ---------------------------------------------------------------------------

def raw_view(bv: Any) -> Any:
    """The view holding the file's bytes: the parent of a PE view, or the view itself."""
    parent = getattr(bv, "parent_view", None)
    return parent if parent is not None else bv


def file_name(bv: Any) -> str:
    """Base name of the analysed file (the original binary, also for a database).

    Inside a project ``original_filename`` is the path of the copy staged in the project
    directory, so the project file's name comes first.
    """
    try:
        project_name = getattr(getattr(bv, "project_file", None), "name", None)
    except Exception:
        project_name = None
    file = getattr(bv, "file", None)
    path = project_name or getattr(file, "original_filename", "") or getattr(file, "filename", "") or ""
    return os.path.basename(str(path).replace("\\", "/"))


def _size(size: int) -> str:
    """``298 MiB``, ``1.5 MiB`` or ``4,096 bytes``."""
    if size % MIB == 0:
        return f"{size // MIB:,} MiB"
    if size >= MIB:
        value = size / MIB
        return f"{value:,.0f} MiB" if value >= 10 else f"{value:,.2f} MiB"
    return f"{size:,} bytes"


def read_file_bytes(bv: Any, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    """All bytes of the file behind ``bv``; raises :class:`TriageInputError` when that is not possible."""
    raw = raw_view(bv)
    length = int(raw.length)
    if length <= 0:
        raise TriageInputError("the view has no file data")
    if length > max_bytes:
        raise TriageInputError(f"the file is {_size(length)} ({length:,} bytes), above the limit of "
                               f"{_size(max_bytes)} ({SIZE_SETTING})")
    data = raw.read(raw.start, length)
    if data is None or len(data) != length:
        got = 0 if data is None else len(data)
        raise TriageInputError(f"only {got:,} of {length:,} bytes of the file could be read")
    return bytes(data)


def looks_like_pe(bv: Any) -> bool:
    """True for PE views and for views whose file starts with ``MZ`` (cheap: reads two bytes)."""
    if bv is None:
        return False
    if is_pe_view(bv):
        return True
    try:
        raw = raw_view(bv)
        return bytes(raw.read(raw.start, 2) or b"") == b"MZ"
    except Exception:
        return False


# ---------------------------------------------------------------------------
# applying results
# ---------------------------------------------------------------------------

def is_pe_view(bv: Any) -> bool:
    return getattr(bv, "view_type", "") == PE_VIEW_TYPE


def view_address(bv: Any, report: TriageReport, va: int) -> Optional[int]:
    """Address in ``bv`` of virtual address ``va`` (relative to the preferred image base).

    Only PE views map the image; the translation follows a rebased view.
    Returns None when ``va`` is not a valid address of the view.
    """
    if not is_pe_view(bv):
        return None
    base = getattr(bv, "image_base", None)
    if base is None:
        base = bv.start
    address = va - report.image_base + int(base)
    if address < 0 or not bv.is_valid_offset(address):
        return None
    return address


@contextlib.contextmanager
def _undo_group(bv: Any) -> Iterator[None]:
    transaction = getattr(bv, "undoable_transaction", None)
    if transaction is None:
        yield
        return
    with transaction():
        yield


@dataclass(frozen=True)
class AnnotateOptions:
    comments: bool = True
    define_tls_functions: bool = True
    tags: bool = True


@dataclass
class ApplyResult:
    """View addresses a run annotated, and those whose annotations of the previous run it removed."""

    comments: List[int] = field(default_factory=list)
    functions: List[int] = field(default_factory=list)
    symbols: List[int] = field(default_factory=list)
    tags: List[int] = field(default_factory=list)
    removed_comments: List[int] = field(default_factory=list)
    removed_tags: List[int] = field(default_factory=list)

    def summary(self) -> str:
        text = (f"{len(self.comments)} comment(s), {len(self.functions)} function(s), {len(self.symbols)} name(s) "
                f"and {len(self.tags)} tag(s) added")
        if self.removed_comments or self.removed_tags:
            text += (f"; PE Triage lines of {len(self.removed_comments)} comment(s) and {len(self.removed_tags)} "
                     "tag(s) of the previous run removed")
        return text


#: Resource kinds (report Note column) that get a tag: a PE image or a high-entropy payload.
_TAGGED_RESOURCE_KINDS = ("PE image", "high entropy")


def _tag_points(bv: Any, report: TriageReport) -> List[Tuple[int, str]]:
    """``(view address, text)`` for every place that gets a ``PE Triage`` tag."""
    points: List[Tuple[int, str]] = []

    def add(va: int, text: str) -> None:
        address = view_address(bv, report, va)
        if address is not None and all(existing != address for existing, _ in points):
            points.append((address, text))

    if report.entry_point:
        add(report.entry_va, f"entry point; {summary_line(report)}")
    if report.entry_target is not None:
        add(report.image_base + report.entry_target, "the entry point jumps here")
    for index, value in enumerate(report.tls_callbacks):
        add(value, f"TLS callback {index} ({index + 1} of {len(report.tls_callbacks)}), runs before the entry point")
    for section in report.sections:
        if section.raw_size and section.entropy >= report.entropy_threshold:
            add(report.image_base + section.virtual_address,
                f"section {section.name} has entropy {section.entropy:.2f} (compressed or encrypted data)")
    for item in report.resources:
        if item.kind in _TAGGED_RESOURCE_KINDS:  # not resources of a known media format
            add(report.image_base + item.rva, f"resource {item.type}/{item.name}/{item.language}: {item.kind}")
    return points


def _tag_type(bv: Any) -> bool:
    getter = getattr(bv, "get_tag_type", None)
    if getter is None:
        return False
    if getter(TAG_TYPE) is None:
        bv.create_tag_type(TAG_TYPE, TAG_ICON)
    return True


def _remove_stale(bv: Any, previous: Optional[TriageState], result: ApplyResult) -> None:
    """Remove the PE Triage comment lines and tags of ``previous`` at addresses this run did not annotate."""
    if previous is None:
        return
    kept = set(result.comments)
    for address in sorted(set(previous.comments) - kept):
        existing = bv.get_comment_at(address) or ""
        cleaned = strip_comment(existing)
        if cleaned != existing:
            bv.set_comment_at(address, cleaned)
            result.removed_comments.append(address)
    remover = getattr(bv, "remove_user_data_tags_of_type", None)
    if remover is None:
        return
    for address in sorted(set(previous.tags) - set(result.tags)):
        remover(address, TAG_TYPE)
        result.removed_tags.append(address)


def apply_report(bv: Any, report: TriageReport, options: AnnotateOptions = AnnotateOptions(),
                 previous: Optional[TriageState] = None) -> ApplyResult:
    """Write comments, tags, TLS callback functions and names into ``bv`` (one undo step).

    Existing functions and symbols are never replaced; existing comment text
    is kept and only PE Triage lines are added or replaced; PE Triage tags
    replace the PE Triage tags of an earlier run at the same address.  With
    ``previous`` (the stored state of the last run) the run replaces that
    run's annotations: its PE Triage comment lines and tags at addresses this
    run does not annotate (because the findings changed or comments or tags
    are now disabled) are removed in the same undo step.
    """
    result = ApplyResult()
    if not report.ok or not is_pe_view(bv):
        if previous is not None and (previous.comments or previous.tags):
            with _undo_group(bv):
                _remove_stale(bv, previous, result)
        return result
    lines: Dict[int, List[str]] = {}
    entry = view_address(bv, report, report.entry_va) if report.entry_point else None
    if entry is not None:
        lines.setdefault(entry, []).append(entry_point_comment(report))
    if report.entry_target is not None:
        target = view_address(bv, report, report.image_base + report.entry_target)
        if target is not None:
            lines.setdefault(target, []).append(entry_target_comment(report))
    callbacks: List[Tuple[int, int]] = []
    total = len(report.tls_callbacks)
    for index, value in enumerate(report.tls_callbacks):
        address = view_address(bv, report, value)
        if address is not None:
            callbacks.append((index, address))
            lines.setdefault(address, []).append(tls_callback_comment(index, total))
    # without a platform the real create_user_function raises, which would revert the whole undo group
    can_create = getattr(bv, "platform", None) is not None
    if options.define_tls_functions and callbacks and not can_create:
        log("warn", f"the view has no platform, so no functions are created for {len(callbacks)} TLS callback(s); "
                    "their names, comments and tags are still added")
    with _undo_group(bv):
        if options.define_tls_functions:
            for index, address in callbacks:
                if can_create and bv.get_function_at(address) is None and bv.create_user_function(address) is not None:
                    result.functions.append(address)
                if bv.get_symbol_at(address) is None:
                    bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, address, tls_callback_name(index)))
                    result.symbols.append(address)
        if options.comments:
            # one write per address, so an entry point that is also a TLS callback keeps both lines
            for address, texts in lines.items():
                bv.set_comment_at(address, merge_comment(bv.get_comment_at(address), texts))
                result.comments.append(address)
        if options.tags and _tag_type(bv):
            for address, text in _tag_points(bv, report):
                bv.remove_user_data_tags_of_type(address, TAG_TYPE)
                bv.add_tag(address, TAG_TYPE, text, True)
                result.tags.append(address)
        _remove_stale(bv, previous, result)
    return result


# ---------------------------------------------------------------------------
# stored state
# ---------------------------------------------------------------------------

def has_state(bv: Any) -> bool:
    """True when the database holds PE Triage metadata (readable or not); never raises."""
    if bv is None:
        return False
    try:
        bv.query_metadata(STATE_KEY)
        return True
    except Exception:
        return False


def load_state_detail(bv: Any) -> Tuple[Optional[TriageState], Optional[str]]:
    """``(state, problem)``: problem is None when there is no stored state, a reason when it is unreadable."""
    try:
        raw = bv.query_metadata(STATE_KEY)
    except KeyError:
        return None, None
    except Exception as exc:
        return None, f"the database metadata could not be read ({exc})"
    if not isinstance(raw, str):
        return None, "the stored data has an unexpected type"
    try:
        return state_from_json(raw), None
    except ParseError as exc:
        return None, str(exc)
    except (ValueError, ArithmeticError, RecursionError) as exc:  # defence in depth: never wedge the commands
        return None, f"{type(exc).__name__}: {exc}"


def load_state(bv: Any) -> Optional[TriageState]:
    """The stored triage state (None when absent, unreadable or written by a newer version)."""
    state, problem = load_state_detail(bv)
    if problem is not None:
        log("warn", f"ignoring the stored PE Triage report: {problem}")
    return state


def save_state(bv: Any, state: TriageState) -> None:
    bv.store_metadata(STATE_KEY, state_to_json(state))


def load_user_signatures(path: str) -> Tuple[Optional[UserDatabase], str]:
    """The user signature database at ``path`` and a status line; ``(None, "")`` when no path is set.

    Problems are reported in the status (and logged), never raised: triage
    then runs with the built-in identifiers only.
    """
    path = (path or "").strip()
    if not path:
        return None, ""
    expanded = os.path.expanduser(path)
    try:
        info = os.stat(expanded)
        key = (os.path.abspath(expanded), int(info.st_mtime_ns), int(info.st_size))
        cached = _SIGNATURE_CACHE.get(key)
        if cached is not None:
            return cached, cached.summary
        if info.st_size > MAX_DATABASE_BYTES:
            raise ParseError(f"the file is larger than {MAX_DATABASE_BYTES // MIB} MiB")
        with open(expanded, "rb") as handle:
            raw = handle.read(MAX_DATABASE_BYTES + 1)
        database = parse_user_database(raw, os.path.basename(expanded))
    except (OSError, ParseError, ValueError) as exc:
        status = f"user signature file {path!r} was not loaded: {exc}"
        log("warn", status)
        return None, status
    _SIGNATURE_CACHE.clear()
    _SIGNATURE_CACHE[key] = database
    if database.skipped:
        log("warn", database.summary)
    return database, database.summary


def log_limits(report: TriageReport) -> None:
    """Log at warn level every search or hash that a limit left incomplete (the report says the same)."""
    notes = limit_notes(report)
    if imphash_note(report):
        notes.append(f"The imphash is {imphash_note(report)}.")
    for note in notes:
        log("warn", f"{report.file_name or 'file'}: {note}")


def run_triage(
    bv: Any,
    options: AnnotateOptions = AnnotateOptions(),
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    progress: Optional[Progress] = None,
    now: Optional[int] = None,
    signature_file: str = "",
    user_signatures: Optional[Tuple[Optional[UserDatabase], str]] = None,
) -> Tuple[TriageReport, ApplyResult]:
    """Read the file behind ``bv``, triage it, annotate the view and store the report.

    The run replaces the annotations of the previous run (see
    :func:`apply_report`); functions and names created for TLS callbacks are
    kept and stay listed.  ``user_signatures`` is the result of
    :func:`load_user_signatures` when the caller loaded the file already
    (``signature_file`` is then not read again).
    """
    if progress is not None:
        progress("reading the file")
    data = read_file_bytes(bv, max_bytes)
    database, status = user_signatures if user_signatures is not None else load_user_signatures(signature_file)
    report = triage(
        data,
        file_name(bv),
        now=int(time.time()) if now is None else now,
        entropy_threshold=entropy_threshold,
        progress=progress,
        user_signatures=database,
        user_signature_status=status,
        tool_version=__version__,
    )
    log_limits(report)
    if progress is not None:
        progress("annotating the view")
    previous = load_state(bv)
    applied = apply_report(bv, report, options, previous)

    def merged(new: List[int], old: Tuple[int, ...]) -> Tuple[int, ...]:
        return tuple(sorted(set(new) | set(old)))

    # comments and tags are replaced, so the state lists this run's; TLS functions and names stay in the view
    save_state(bv, TriageState(
        report,
        tuple(sorted(set(applied.comments))),
        merged(applied.functions, previous.functions if previous is not None else ()),
        merged(applied.symbols, previous.symbols if previous is not None else ()),
        tuple(sorted(set(applied.tags))),
    ))
    return report, applied


@dataclass(frozen=True)
class ClearResult:
    had_state: bool
    comments: int = 0
    tags: int = 0


def clear_annotations(bv: Any) -> ClearResult:
    """Remove PE Triage comment lines and tags and the stored report (comments and tags in one undo step).

    Functions and names created for TLS callbacks are kept (use undo right
    after a triage run to remove them).
    """
    state, problem = load_state_detail(bv)
    if state is None and problem is None:
        return ClearResult(False)
    if state is not None:
        comment_addresses: List[int] = list(state.comments)
        tag_addresses: List[int] = list(state.tags)
    else:  # the stored state is unreadable: find the plugin's own comment lines and tags in the whole view
        comment_addresses, tag_addresses = _annotated_addresses(bv)
    comments = 0
    tags = 0
    if comment_addresses or tag_addresses:
        with _undo_group(bv):
            for address in comment_addresses:
                existing = bv.get_comment_at(address) or ""
                cleaned = strip_comment(existing)
                if cleaned != existing:
                    bv.set_comment_at(address, cleaned)
                    comments += 1
            remover = getattr(bv, "remove_user_data_tags_of_type", None)
            if remover is not None:
                for address in tag_addresses:
                    if _has_triage_tag(bv, address):  # count only tags that are there
                        remover(address, TAG_TYPE)
                        tags += 1
    bv.remove_metadata(STATE_KEY)
    return ClearResult(True, comments, tags)


def _has_triage_tag(bv: Any, address: int) -> bool:
    """True when a ``PE Triage`` tag is at ``address`` (assumed when the view cannot list its tags)."""
    getter = getattr(bv, "get_tags_at", None)
    if getter is None:
        return True
    return any(getattr(getattr(tag, "type", None), "name", None) == TAG_TYPE for tag in getter(address))


def _annotated_addresses(bv: Any) -> Tuple[List[int], List[int]]:
    """Addresses with a PE Triage comment line, and with a ``PE Triage`` tag, anywhere in ``bv``."""
    comments = getattr(bv, "address_comments", None) or {}
    with_lines = sorted(int(address) for address, text in comments.items()
                        if text and strip_comment(str(text)) != str(text))
    getter = getattr(bv, "get_tags", None)
    tagged = sorted({int(address) for address, tag in (getter() if getter is not None else ())
                     if getattr(getattr(tag, "type", None), "name", None) == TAG_TYPE})
    return with_lines, tagged


def view_context(bv: Any, state: Optional[TriageState] = None) -> Optional[ViewContext]:
    """The view facts the report shows (view addresses, names of TLS callbacks, annotations of the last run)."""
    if not is_pe_view(bv):
        return None
    base = getattr(bv, "image_base", None)
    base = int(base) if base is not None else int(bv.start)
    names: Dict[int, str] = {}
    report = state.report if state is not None else None
    if report is not None:
        for value in report.tls_callbacks:
            address = value - report.image_base + base
            try:
                symbol = bv.get_symbol_at(address)
                function = bv.get_function_at(address)
            except Exception:
                continue
            name = getattr(symbol, "name", None) or getattr(function, "name", None)
            if name:
                names[address] = str(name)
    if state is None:
        return ViewContext(base, names)
    return ViewContext(base, names, state.comments, state.functions, state.symbols, state.tags)


def show_report(bv: Any, report: TriageReport, state: Optional[TriageState] = None) -> None:
    """Open the report in a Binary Ninja report tab (addresses link into the view)."""
    title = f"PE Triage: {report.file_name or 'report'}"
    context = view_context(bv, state if state is not None else TriageState(report))
    bv.show_markdown_report(title, render_markdown(report, context), render_text(report, context))
