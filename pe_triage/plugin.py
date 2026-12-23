"""PE Triage registration: settings, commands and the background tasks.

:func:`register` is idempotent; the package entry point calls it once when
Binary Ninja loads the plugin.
"""

from __future__ import annotations

import functools
import json
import os
import stat
import threading
import time
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Iterator, List, Optional, Tuple

import binaryninja
from binaryninja import (
    BackgroundTaskThread,
    BinaryViewType,
    MessageBoxButtonResult,
    MessageBoxButtonSet,
    MessageBoxIcon,
    PluginCommand,
    Settings,
)

from . import bn_adapter as adapter
from .core.anomalies import DEFAULT_ENTROPY_THRESHOLD
from .core.batch import BatchResult, batch_to_markdown, batch_to_text, export_kind, render_batch
from .core.render import render_markdown, render_text, summary_line
from .core.report import TriageReport, triage
from .core.serialize import report_to_json

__all__ = [
    "register",
    "read_config",
    "Config",
    "TriageTask",
    "BatchTask",
    "cmd_triage",
    "cmd_show_report",
    "cmd_export_json",
    "cmd_export_markdown",
    "cmd_clear",
    "cmd_batch",
    "cmd_export_batch",
    "last_batch",
    "COMMANDS",
    "SETTINGS",
]

_REGISTERED = False

#: Views (by :func:`_view_key`) with a triage run in progress, so two runs never annotate one view at once.
_IN_FLIGHT: set = set()
_IN_FLIGHT_LOCK = threading.Lock()

GROUP = "pe_triage"
TITLE = "PE Triage"
MENU = "PE Triage\\"
MIB = 1024 * 1024
DEFAULT_MAX_MIB = 256
MAX_MAX_MIB = 4096
#: Files a batch run triages at most.
MAX_BATCH_FILES = 5000
#: Names counted at most after MAX_BATCH_FILES (no file is opened), so the summary can say "at least N".
MAX_COUNTED_FILES = 1_000_000

_NOT_PERSISTED = ["SettingsProjectScope", "SettingsResourceScope"]


def _setting(title: str, kind: str, default: Any, description: str, **extra: Any) -> dict:
    props = {"title": title, "type": kind, "default": default, "description": description, "ignore": _NOT_PERSISTED}
    props.update(extra)
    return props


SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("pe_triage.addComments", _setting(
        "Add comments", "boolean", True,
        "Write a comment with the triage summary at the entry point, at the code the entry point jumps to and at "
        "every TLS callback. Existing comment text is kept.",
    )),
    ("pe_triage.addTags", _setting(
        "Add tags", "boolean", True,
        "Add 'PE Triage' tags (listed in the Tags sidebar) at the entry point, its jump target, TLS callbacks, "
        "high-entropy sections and suspicious resources.",
    )),
    ("pe_triage.defineTlsCallbacks", _setting(
        "Define TLS callbacks", "boolean", True,
        "Create a function at every TLS callback that has none, and name it tls_callback_N when it has no symbol.",
    )),
    ("pe_triage.entropyThreshold", _setting(
        "Entropy threshold", "number", DEFAULT_ENTROPY_THRESHOLD,
        "Entropy in bits per byte (0-8) from which a section, resource or the overlay counts as compressed or "
        "encrypted.",
        minValue=0, maxValue=8,
    )),
    ("pe_triage.maxFileSizeMiB", _setting(
        "Maximum file size (MiB)", "number", DEFAULT_MAX_MIB,
        "Files larger than this are not triaged (the whole file is read into memory).",
        minValue=1, maxValue=MAX_MAX_MIB,
    )),
    ("pe_triage.signatureFile", _setting(
        "User signature file", "string", "",
        "Optional PEiD-style userdb.txt or PE Triage JSON signature file whose signatures are checked in addition "
        "to the built-in identifiers (no packer or protector byte signatures are built in). Leave empty to use only "
        "the built-in identifiers. A file that cannot be loaded is reported in a message box when you run Triage "
        "file or Triage folder...",
        uiSelectionAction="file",
    )),
    ("pe_triage.runOnOpen", _setting(
        "Triage on open", "boolean", False,
        "Triage PE files automatically when their initial analysis completes (unless a report is already stored). "
        "The run applies the annotations enabled above (comments, tags, TLS functions and names) and stores the "
        "report, so the database is modified and Binary Ninja asks to save it; a summary is logged and no report "
        "tab opens.",
    )),
)


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Config:
    """A validated snapshot of the PE Triage settings."""

    add_comments: bool = True
    define_tls: bool = True
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD
    max_bytes: int = DEFAULT_MAX_MIB * MIB
    run_on_open: bool = False
    add_tags: bool = True
    signature_file: str = ""

    @property
    def options(self) -> adapter.AnnotateOptions:
        return adapter.AnnotateOptions(comments=self.add_comments, define_tls_functions=self.define_tls,
                                       tags=self.add_tags)


def read_config() -> Config:
    """Read the settings; values outside their range are clamped, unreadable ones use the defaults."""
    settings = Settings()

    def get(key: str, getter: str, default: Any) -> Any:
        try:
            if not settings.contains(key):
                return default
            return getattr(settings, getter)(key)
        except Exception as exc:
            adapter.log("warn", f"could not read setting {key}: {exc}")
            return default

    threshold = float(get("pe_triage.entropyThreshold", "get_double", DEFAULT_ENTROPY_THRESHOLD))
    if threshold != threshold:  # NaN
        threshold = DEFAULT_ENTROPY_THRESHOLD
    mib = int(get("pe_triage.maxFileSizeMiB", "get_integer", DEFAULT_MAX_MIB))
    return Config(
        add_comments=bool(get("pe_triage.addComments", "get_bool", True)),
        define_tls=bool(get("pe_triage.defineTlsCallbacks", "get_bool", True)),
        entropy_threshold=max(0.0, min(8.0, threshold)),
        max_bytes=max(1, min(MAX_MAX_MIB, mib)) * MIB,
        run_on_open=bool(get("pe_triage.runOnOpen", "get_bool", False)),
        add_tags=bool(get("pe_triage.addTags", "get_bool", True)),
        signature_file=str(get("pe_triage.signatureFile", "get_string", "") or ""),
    )


# ---------------------------------------------------------------------------
# background tasks and UI helpers
# ---------------------------------------------------------------------------

class _Cancelled(Exception):
    pass


def _display(text: str) -> str:
    """``text`` made safe for Binary Ninja's UTF-8 strings: lone surrogates (undecodable file names) are escaped."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _ui() -> bool:
    try:
        return bool(binaryninja.core_ui_enabled())
    except Exception:
        return False


def _error(message: str, dialog: bool = True) -> None:
    adapter.log("error", message)
    if dialog and _ui():
        binaryninja.show_message_box(TITLE, message, MessageBoxButtonSet.OKButtonSet, MessageBoxIcon.ErrorIcon)


def _warning(message: str, dialog: bool = True) -> None:
    adapter.log("warn", message)
    if dialog and _ui():
        binaryninja.show_message_box(TITLE, message, MessageBoxButtonSet.OKButtonSet, MessageBoxIcon.WarningIcon)


def _signature_warning(status: str) -> str:
    return (f"The {status[0].lower()}{status[1:]}.\n\nTriage used only the built-in identifiers. Check the setting "
            "'User signature file' (pe_triage.signatureFile).")


def _notice(message: str, dialog: bool = True) -> None:
    adapter.log("info", message)
    if dialog and _ui():
        binaryninja.show_message_box(TITLE, message, MessageBoxButtonSet.OKButtonSet, MessageBoxIcon.InformationIcon)


def _confirm(question: str) -> bool:
    """Ask a yes/no question in the UI; headless runs proceed without asking."""
    if not _ui():
        return True
    answer = binaryninja.show_message_box(TITLE, question, MessageBoxButtonSet.YesNoButtonSet,
                                          MessageBoxIcon.QuestionIcon)
    return answer == MessageBoxButtonResult.YesButton


def _view_key(bv: Any) -> Any:
    """What identifies the binary behind ``bv`` (its file session; all views of one file share it)."""
    try:
        file = getattr(bv, "file", None)
        session = getattr(file, "session_id", None)
    except Exception:
        file, session = None, None
    if session is not None:
        return ("session", session)
    return ("object", id(file if file is not None else bv))


def _claim(key: Any) -> bool:
    """Mark a triage run of ``key`` as in progress; False when one already is."""
    with _IN_FLIGHT_LOCK:
        if key in _IN_FLIGHT:
            return False
        _IN_FLIGHT.add(key)
        return True


def _release(key: Any) -> None:
    with _IN_FLIGHT_LOCK:
        _IN_FLIGHT.discard(key)


class TriageTask(BackgroundTaskThread):
    """Cancellable background triage of one view; failures are logged and, for manual runs, shown.

    ``key`` is the in-progress claim (see :func:`_claim`) the run releases when it ends.
    """

    def __init__(self, bv: Any, config: Config, show: bool = True, key: Any = None) -> None:
        super().__init__("PE Triage: starting", True)
        self.bv = bv
        self.config = config
        self.show = show
        self.key = key
        self.report: Optional[TriageReport] = None
        self.error: Optional[str] = None
        #: Why the user signature file was not loaded ("" when it was, or when none is set).
        self.signature_problem = ""

    def _step(self, message: str) -> None:
        self.progress = f"PE Triage: {message}"
        if self.cancelled:
            raise _Cancelled()

    def run(self) -> None:
        try:
            self._run()
        finally:
            if self.key is not None:
                _release(self.key)

    def _run(self) -> None:
        try:
            signatures = adapter.load_user_signatures(self.config.signature_file)
            if signatures[0] is None and signatures[1]:
                self.signature_problem = signatures[1]
            report, applied = adapter.run_triage(
                self.bv,
                self.config.options,
                max_bytes=self.config.max_bytes,
                entropy_threshold=self.config.entropy_threshold,
                progress=self._step,
                signature_file=self.config.signature_file,
                user_signatures=signatures,
            )
        except _Cancelled:
            adapter.log("info", "triage cancelled; nothing was changed")
            return
        except adapter.TriageInputError as exc:
            self.error = str(exc)
            _error(f"Cannot triage this file: {exc}", self.show)
            return
        except Exception as exc:
            self.error = traceback.format_exc()
            adapter.log("error", f"triage failed:\n{self.error}")
            if self.show:
                _error(f"Triage failed: {exc}. See the log for details.")
            return
        self.report = report
        adapter.log("info", f"{report.file_name or 'file'}: {summary_line(report)} ({applied.summary()})")
        if self.show and _ui():
            adapter.show_report(self.bv, report, adapter.load_state(self.bv))
        if self.show and self.signature_problem:
            _warning(_signature_warning(self.signature_problem))


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed:\n{traceback.format_exc()}")
            _error(f"{TITLE} command failed: {exc}. See the log for details.")
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    try:
        return bv is not None
    except Exception:
        return False


def _can_triage(bv: Any) -> bool:
    try:
        return adapter.looks_like_pe(bv)
    except Exception:
        return False


def _has_report(bv: Any) -> bool:
    try:
        return adapter.has_state(bv)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def _start_triage(bv: Any, config: Config, show: bool, key: Any) -> TriageTask:
    """Start a triage run that holds the claim ``key`` (released here if the run does not start)."""
    try:
        task = TriageTask(bv, config, show=show, key=key)
        task.start()
    except BaseException:
        _release(key)
        raise
    return task


def cmd_triage(bv: Any) -> Optional[TriageTask]:
    """Triage the file behind the view and show the report (not while a run for the same binary is going on)."""
    key = _view_key(bv)
    if not _claim(key):
        _notice("PE Triage is already running for this binary.")
        return None
    try:
        config = read_config()
    except BaseException:
        _release(key)
        raise
    return _start_triage(bv, config, True, key)


def _stored_report(bv: Any) -> Optional[TriageReport]:
    state, problem = adapter.load_state_detail(bv)
    if problem is not None:
        _notice(f"The stored PE Triage report could not be read ({problem}). Run 'Triage file' again.")
        return None
    if state is None:
        _notice("No stored PE Triage report for this binary. Run 'Triage file' first.")
        return None
    return state.report


def cmd_show_report(bv: Any) -> Optional[TriageReport]:
    """Show the report stored by the last triage run."""
    report = _stored_report(bv)
    if report is None:
        return None
    if _ui():
        adapter.show_report(bv, report, adapter.load_state(bv))
    else:
        adapter.log("info", render_text(report, adapter.view_context(bv, adapter.load_state(bv))))
    return report


def _write_text(path: str, text: str) -> None:
    """Write ``text`` to ``path`` as UTF-8 with LF line ends (the file gets the usual permissions)."""
    with open(path, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(text)


def _default_name(name: str, suffix: str) -> str:
    """The file name the save dialog suggests: the base name of the stored ``name`` (which comes from the
    database and is not trusted), without path parts, control or reserved characters, plus ``suffix``."""
    base = os.path.basename(str(name).replace("\\", "/"))
    base = "".join(char for char in base if char.isprintable() and char not in '<>:"|?*').lstrip(". ")[:128]
    return (os.path.splitext(base)[0] or "report") + suffix


def _export(bv: Any, prompt: str, extension: str, suffix: str, render: Callable[[TriageReport], str]) -> Optional[str]:
    report = _stored_report(bv)
    if report is None:
        return None
    default = _default_name(report.file_name or "report", suffix)
    path = binaryninja.get_save_filename_input(prompt, extension, default)
    if not path:
        return None
    if isinstance(path, bytes):
        path = path.decode("utf-8", "replace")
    try:
        _write_text(path, render(report))
    except OSError as exc:
        _error(f"Could not write {path}: {exc}")
        return None
    adapter.log("info", f"wrote the triage report to {path}")
    return path


def cmd_export_json(bv: Any) -> Optional[str]:
    """Write the stored report to a JSON file chosen by the user."""
    return _export(bv, "Export PE triage report", "*.json", ".pe-triage.json",
                   lambda report: report_to_json(report, indent=2) + "\n")


def cmd_export_markdown(bv: Any) -> Optional[str]:
    """Write the stored report to a Markdown file chosen by the user."""
    return _export(bv, "Export PE triage report as Markdown", "*.md", ".pe-triage.md",
                   lambda report: render_markdown(report))


def cmd_clear(bv: Any) -> Optional[adapter.ClearResult]:
    """Remove PE Triage comments, tags and the stored report (after a confirmation in the UI).

    Not while a triage run for the same binary is going on: it would annotate and store state at the same time.
    """
    key = _view_key(bv)
    if not _claim(key):
        _notice("PE Triage is already running for this binary.")
        return None
    try:
        if not adapter.has_state(bv):
            _notice("Nothing to clear: this binary has no stored PE Triage report.")
            return None
        if not _confirm("Remove the PE Triage comment lines, tags and the stored report from this binary?\n\n"
                        "Functions and names created for TLS callbacks are kept. Comments and tags can be restored "
                        "with Undo, the stored report only by running 'Triage file' again."):
            return None
        result = adapter.clear_annotations(bv)
    finally:
        _release(key)
    _notice(f"Removed PE Triage lines from {result.comments} comment(s), {result.tags} tag(s) and the stored report.")
    return result


class _BatchHistory:
    """The summary of the last completed folder triage run (kept until Binary Ninja exits)."""

    latest: Optional[BatchResult] = None


def last_batch() -> Optional[BatchResult]:
    """The summary of the last folder triage run of this session (None before the first)."""
    return _BatchHistory.latest


EXPORT_HINT = "Use Plugins > PE Triage > Export folder triage... to save this table as CSV, JSON or Markdown."


class BatchTask(BackgroundTaskThread):
    """Triage every PE file below a folder (without opening them in Binary Ninja) and show a summary table.

    A file whose triage fails is listed as skipped with the reason; an error
    that stops the run (or a cancel) keeps the rows triaged until then. The
    summary stays available to **Export folder triage...** until Binary Ninja
    exits.
    """

    def __init__(self, bv: Any, folder: str, config: Config, show: bool = True) -> None:
        super().__init__("PE Triage: scanning the folder", True)
        self.bv = bv
        self.folder = folder
        self.config = config
        self.show = show
        self.rows: List[Tuple[str, TriageReport]] = []
        self.skipped: List[Tuple[str, str]] = []
        #: Files after the first one beyond MAX_BATCH_FILES (counted, never opened; a lower bound).
        self.not_examined = 0
        #: Regular files that do not start with MZ (not PE files, ignored).
        self.not_pe = 0
        self.signature_status = ""
        self.signature_problem = ""
        self.cancelled_early = False
        self.failure = ""
        self.result: Optional[BatchResult] = None

    def _relative(self, path: str) -> str:
        try:
            return os.path.relpath(path, self.folder)
        except ValueError:  # another drive (Windows)
            return path

    def _files(self) -> List[str]:
        """The files to examine, in sorted order; unreadable subfolders and the files beyond
        :data:`MAX_BATCH_FILES` are listed as skipped, so the summary shows that it is incomplete."""
        paths: List[str] = []
        counting = []  # set once the file limit is reached: the rest of the walk only counts names

        def unreadable(error: OSError) -> None:
            if counting:
                return  # a folder beyond the limit would not have been examined anyway
            self.skipped.append((self._relative(error.filename or self.folder),
                                 f"folder not read: {error.strerror or error}"))

        walk = os.walk(self.folder, onerror=unreadable)
        for directory, subdirectories, files in walk:
            subdirectories.sort()
            for position, name in enumerate(sorted(files)):
                path = os.path.join(directory, name)
                if len(paths) >= MAX_BATCH_FILES:
                    self.skipped.append((self._relative(path),
                                         f"not examined: the folder holds more than {MAX_BATCH_FILES} files "
                                         "(this and later files were skipped)"))
                    counting.append(True)
                    self._count_rest(len(files) - position - 1, walk)
                    return paths
                paths.append(path)
        return paths

    def _count_rest(self, count: int, walk: Iterator[Tuple[str, List[str], List[str]]]) -> None:
        """Count the files after the first one beyond the limit (names only, up to MAX_COUNTED_FILES)."""
        for _, subdirectories, files in walk:
            if count >= MAX_COUNTED_FILES or self.cancelled:
                break
            subdirectories.sort()
            count += len(files)
        self.not_examined = min(count, MAX_COUNTED_FILES)

    def _read(self, path: str, relative: str) -> Optional[bytes]:
        limit = self.config.max_bytes
        try:
            info = os.stat(path)
            if not stat.S_ISREG(info.st_mode):
                return None  # FIFOs, devices and sockets are not PE files (opening a FIFO would block)
            if info.st_size > limit:
                self.skipped.append((relative, "larger than the size limit"))
                return None
            with open(path, "rb") as handle:
                if handle.read(2) != b"MZ":
                    self.not_pe += 1
                    return None
                handle.seek(0)
                data = handle.read(limit + 1)  # bounded: the file may have grown since the size check
            if len(data) > limit:
                self.skipped.append((relative, "larger than the size limit"))
                return None
            return data
        except OSError as exc:
            self.skipped.append((relative, str(exc)))
            return None

    def _poll(self, message: str) -> None:
        """Progress callback of :func:`triage`: ends the current file's triage when the run is cancelled."""
        if self.cancelled:
            raise _Cancelled()

    def _triage_all(self) -> None:
        database, status = adapter.load_user_signatures(self.config.signature_file)
        self.signature_status = status
        if database is None and status:
            self.signature_problem = status
        paths = self._files()
        for number, path in enumerate(paths, 1):
            if self.cancelled:
                self.cancelled_early = True
                adapter.log("info", f"batch triage cancelled after {len(self.rows)} file(s)")
                break
            relative = _display(os.path.relpath(path, self.folder))
            self.progress = f"PE Triage: {number}/{len(paths)} {relative}"
            data = self._read(path, relative)
            if data is None:
                continue
            try:
                report = triage(data, _display(os.path.basename(path)), entropy_threshold=self.config.entropy_threshold,
                                user_signatures=database, user_signature_status=status,
                                tool_version=adapter.__version__, progress=self._poll)
            except _Cancelled:  # cancelled during this file: it is not listed (before the generic handler)
                self.cancelled_early = True
                adapter.log("info", f"batch triage cancelled after {len(self.rows)} file(s)")
                break
            except Exception as exc:  # one file must not end the run (MemoryError included)
                adapter.log("error", _display(f"triage of {path} failed:\n{traceback.format_exc()}"))
                self.skipped.append((relative, f"triage failed: {type(exc).__name__}: {exc}"))
                continue
            finally:
                del data
            adapter.log_limits(report)  # what a limit left incomplete, at warn level (the summary notes it too)
            self.rows.append((relative, report))

    def run(self) -> None:
        try:
            self._triage_all()
        except Exception as exc:
            self.failure = f"{type(exc).__name__}: {exc}"
            adapter.log("error", f"batch triage of {self.folder} stopped:\n{traceback.format_exc()}")
            _error(f"Folder triage stopped early: {exc}. The {len(self.rows)} file(s) triaged until then are "
                   "listed; see the log for details.", self.show)
        try:
            self._publish()
        except Exception as exc:  # the triaged rows must not vanish silently with the summary
            adapter.log("error", f"summary of the batch triage of {self.folder} failed:\n{traceback.format_exc()}")
            kept = self.result is not None and _BatchHistory.latest is self.result
            where = ("The results can still be saved with Export folder triage" if kept
                     else "No summary was kept for export")
            _error(f"Folder triage of {len(self.rows)} file(s) finished, but its summary could not be shown: "
                   f"{type(exc).__name__}: {exc}. {where}; see the log for details.", self.show)
        if self.show and self.signature_problem:
            _warning(_signature_warning(self.signature_problem))

    def _publish(self) -> None:
        """Build the BatchResult, keep it for export, then show it (or log it when headless)."""
        self.result = BatchResult(
            self.folder, tuple(self.rows), tuple(self.skipped), self.signature_status, self.cancelled_early,
            self.failure, int(time.time()), adapter.__version__, self.not_examined, self.not_pe,
        )
        self.rows = list(self.result.ranked)
        _BatchHistory.latest = self.result
        adapter.log("info", f"batch triage of {self.folder}: {len(self.rows)} PE file(s), {len(self.skipped)} skipped")
        markdown, text = self.render()
        if self.show and _ui():
            try:
                self.bv.show_markdown_report(f"PE Triage: {os.path.basename(self.folder) or self.folder}",
                                             markdown, text)
            except Exception:
                adapter.log("info", text)  # the report window failed: keep the plain-text table in the log
                raise
        else:
            adapter.log("info", text)

    def render(self) -> Tuple[str, str]:
        """The summary as Markdown (with the export hint) and as plain text."""
        result = self.result or BatchResult(self.folder, tuple(self.rows), tuple(self.skipped), self.signature_status,
                                            not_examined=self.not_examined, not_pe=self.not_pe)
        return batch_to_markdown(result) + "\n" + EXPORT_HINT + "\n", batch_to_text(result)


def cmd_batch(bv: Any) -> Optional[BatchTask]:
    """Ask for a folder and triage every PE file in it (recursively), without changing any database."""
    folder = binaryninja.get_directory_name_input("Folder with PE files to triage", "")
    if not folder:
        return None
    if isinstance(folder, bytes):
        folder = folder.decode("utf-8", "replace")
    if not os.path.isdir(folder):
        _error(f"{folder} is not a folder.")
        return None
    task = BatchTask(bv, folder, read_config())
    task.start()
    return task


def cmd_export_batch(bv: Any) -> Optional[str]:
    """Write the summary of the last folder triage run to a CSV, JSON or Markdown file chosen by the user."""
    result = last_batch()
    if result is None:
        _notice("No folder has been triaged in this session. Run 'Triage folder...' first.")
        return None
    default = (os.path.basename(os.path.normpath(result.folder)) or "folder") + ".pe-triage.csv"
    path = binaryninja.get_save_filename_input("Export folder triage (.csv, .json or .md)", "*.csv *.json *.md",
                                               default)
    if not path:
        return None
    if isinstance(path, bytes):
        path = path.decode("utf-8", "replace")
    if not os.path.splitext(path)[1]:
        path += ".csv"
    kind = export_kind(path)
    try:
        _write_text(path, render_batch(result, kind))
    except OSError as exc:
        _error(f"Could not write {path}: {exc}")
        return None
    adapter.log("info", f"wrote the folder triage summary ({kind}, {len(result.rows)} file(s)) to {path}")
    return path


def _has_batch(bv: Any) -> bool:
    return last_batch() is not None


COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("view", MENU + "Triage file",
     "Detect packers, compilers and installers, decode the Rich header, compute the imphash, find TLS callbacks, "
     "score anomalies and annotate the view",
     cmd_triage, _can_triage),
    ("view", MENU + "Show stored report",
     "Show the report of the last triage run stored in this database", cmd_show_report, _has_report),
    ("view", MENU + "Export report as JSON...",
     "Write the stored triage report to a JSON file", cmd_export_json, _has_report),
    ("view", MENU + "Export report as Markdown...",
     "Write the stored triage report to a Markdown file", cmd_export_markdown, _has_report),
    ("view", MENU + "Clear annotations...",
     "Remove PE Triage comment lines, tags and the stored report from this binary (asks first)", cmd_clear,
     _has_report),
    ("view", MENU + "Triage folder...",
     "Triage every PE file in a folder without opening it and show a table sorted by anomaly score", cmd_batch,
     _valid_view),
    ("view", MENU + "Export folder triage...",
     "Write the summary of the last folder triage run to a CSV, JSON or Markdown file", cmd_export_batch,
     _has_batch),
)


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def _on_initial_analysis(bv: Any) -> None:
    try:
        config = read_config()
        if not config.run_on_open or not adapter.is_pe_view(bv) or adapter.has_state(bv):
            return
        key = _view_key(bv)
        if not _claim(key):
            return  # a manual run for this binary is in progress; it stores the report
        _start_triage(bv, config, False, key)
    except Exception as exc:
        adapter.log("warn", f"automatic triage failed to start: {exc}")


def _register_settings() -> None:
    settings = Settings()
    settings.register_group(GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)):
            adapter.log("warn", f"could not register setting {key}")


def _register_commands() -> None:
    for _, name, description, action, is_valid in COMMANDS:
        PluginCommand.register(name, description, _safe(action), is_valid)


def register() -> bool:
    """Register settings, commands and the on-open hook (once); returns False when already registered."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    _register_commands()
    BinaryViewType.add_binaryview_initial_analysis_completion_event(_on_initial_analysis)
    return True
