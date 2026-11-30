"""PE Triage registration: settings, commands and the background tasks.

:func:`register` is idempotent; the package entry point calls it once when
Binary Ninja loads the plugin.
"""

from __future__ import annotations

import functools
import json
import os
import tempfile
import time
import traceback
from dataclasses import dataclass
from typing import Any, Callable, List, Optional, Tuple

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

GROUP = "pe_triage"
TITLE = "PE Triage"
MENU = "PE Triage\\"
MIB = 1024 * 1024
DEFAULT_MAX_MIB = 256
MAX_MAX_MIB = 4096
#: Files a batch run triages at most.
MAX_BATCH_FILES = 5000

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
        "Optional PEiD userdb.txt or PE Triage JSON signature file whose signatures are checked in addition to "
        "the built-in ones. Leave empty to use only the built-in signatures. A file that cannot be loaded is "
        "reported in a message box when you run Triage file.",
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
    return (f"The {status[0].lower()}{status[1:]}.\n\nTriage used only the built-in signatures. Check the setting "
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


class TriageTask(BackgroundTaskThread):
    """Cancellable background triage of one view; failures are logged and, for manual runs, shown."""

    def __init__(self, bv: Any, config: Config, show: bool = True) -> None:
        super().__init__("PE Triage: starting", True)
        self.bv = bv
        self.config = config
        self.show = show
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

def cmd_triage(bv: Any) -> TriageTask:
    """Triage the file behind the view and show the report."""
    task = TriageTask(bv, read_config(), show=True)
    task.start()
    return task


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


def _atomic_write(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    handle, temporary = tempfile.mkstemp(prefix=".pe-triage-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _export(bv: Any, prompt: str, extension: str, suffix: str, render: Callable[[TriageReport], str]) -> Optional[str]:
    report = _stored_report(bv)
    if report is None:
        return None
    default = os.path.splitext(report.file_name or "report")[0] + suffix
    path = binaryninja.get_save_filename_input(prompt, extension, default)
    if not path:
        return None
    if isinstance(path, bytes):
        path = path.decode("utf-8", "replace")
    try:
        _atomic_write(path, render(report))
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
    """Remove PE Triage comments, tags and the stored report (after a confirmation in the UI)."""
    if not adapter.has_state(bv):
        _notice("Nothing to clear: this binary has no stored PE Triage report.")
        return None
    if not _confirm("Remove the PE Triage comment lines, tags and the stored report from this binary?\n\n"
                    "Functions and names created for TLS callbacks are kept. Comments and tags can be restored "
                    "with Undo, the stored report only by running 'Triage file' again."):
        return None
    result = adapter.clear_annotations(bv)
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
        self.signature_status = ""
        self.signature_problem = ""
        self.cancelled_early = False
        self.failure = ""
        self.result: Optional[BatchResult] = None

    def _files(self) -> List[str]:
        paths: List[str] = []
        for directory, subdirectories, files in os.walk(self.folder):
            subdirectories.sort()
            for name in sorted(files):
                paths.append(os.path.join(directory, name))
                if len(paths) >= MAX_BATCH_FILES:
                    return paths
        return paths

    def _read(self, path: str, relative: str) -> Optional[bytes]:
        try:
            if os.path.getsize(path) > self.config.max_bytes:
                self.skipped.append((relative, "larger than the size limit"))
                return None
            with open(path, "rb") as handle:
                if handle.read(2) != b"MZ":
                    return None
                handle.seek(0)
                return handle.read()
        except OSError as exc:
            self.skipped.append((relative, str(exc)))
            return None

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
            relative = os.path.relpath(path, self.folder)
            self.progress = f"PE Triage: {number}/{len(paths)} {relative}"
            data = self._read(path, relative)
            if data is None:
                continue
            try:
                report = triage(data, os.path.basename(path), entropy_threshold=self.config.entropy_threshold,
                                user_signatures=database, user_signature_status=status,
                                tool_version=adapter.__version__)
            except Exception as exc:  # one file must not end the run (MemoryError included)
                adapter.log("error", f"triage of {path} failed:\n{traceback.format_exc()}")
                self.skipped.append((relative, f"triage failed: {type(exc).__name__}: {exc}"))
                continue
            finally:
                del data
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
            self.failure, int(time.time()), adapter.__version__,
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
        result = self.result or BatchResult(self.folder, tuple(self.rows), tuple(self.skipped), self.signature_status)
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
        _atomic_write(path, render_batch(result, kind))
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
        TriageTask(bv, config, show=False).start()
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
