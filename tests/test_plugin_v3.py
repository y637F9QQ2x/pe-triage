"""Folder triage isolation and export, and the user signature file setting."""

from __future__ import annotations

import csv
import io
import json
import os

import pytest

import binaryninja as bn
from pe_builder import PEBuilder, SectionSpec
from pe_triage.core.pe_parser import parse_pe


def _views(data: bytes):
    info = parse_pe(data)
    raw = bn.BinaryView(data, view_type="Raw", filename=r"C:\samples\sample.exe")
    pe = bn.BinaryView(bytes(info.optional_header.size_of_image), start=info.image_base, view_type="PE",
                       parent_view=raw)
    return raw, pe


def _sample() -> bytes:
    return PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])]).build().bytes()


@pytest.fixture
def batch_env(plugin_env, monkeypatch):
    monkeypatch.setattr(plugin_env._BatchHistory, "latest", None)
    return plugin_env


def _folder(tmp_path, count: int = 3):
    for index in range(count):
        (tmp_path / f"{index}.exe").write_bytes(_sample())
    (tmp_path / "packed.exe").write_bytes(PEBuilder(sections=[SectionSpec(b"UPX0", b"\xc3")]).build().bytes())
    return tmp_path


# -- isolation ------------------------------------------------------------------------------

def test_one_failing_file_does_not_end_the_run(batch_env, tmp_path, monkeypatch):
    _folder(tmp_path)
    real = batch_env.triage

    def flaky(data, name, **kwargs):
        if name == "1.exe":
            raise MemoryError("out of memory")
        return real(data, name, **kwargs)

    monkeypatch.setattr(batch_env, "triage", flaky)
    bn.UI_ENABLED = True
    task = batch_env.BatchTask(bn.BinaryView(b""), str(tmp_path), batch_env.read_config())
    task.start()
    assert {path for path, _ in task.rows} == {"0.exe", "2.exe", "packed.exe"}
    assert task.skipped == [("1.exe", "triage failed: MemoryError: out of memory")]
    assert task.result.failure == "" and bn.MESSAGES == []
    assert any(entry[0] == "error" and "triage of" in entry[1] and "MemoryError" in entry[1] for entry in bn.LOG)
    title, markdown, _ = task.bv.reports[-1]
    assert "| - | 1\\.exe | skipped: triage failed\\: MemoryError\\: out of memory |" in markdown
    assert batch_env.EXPORT_HINT in markdown


def test_an_error_that_stops_the_run_keeps_the_rows_and_is_shown(batch_env, tmp_path, monkeypatch):
    _folder(tmp_path)
    real = batch_env.BatchTask._read
    calls = []

    def failing(self, path, relative):
        calls.append(relative)
        if len(calls) == 3:
            raise RuntimeError("disk vanished")
        return real(self, path, relative)

    monkeypatch.setattr(batch_env.BatchTask, "_read", failing)
    bn.UI_ENABLED = True
    task = batch_env.BatchTask(bn.BinaryView(b""), str(tmp_path), batch_env.read_config())
    task.start()
    assert len(task.rows) == 2 and task.result.failure == "RuntimeError: disk vanished"
    assert bn.MESSAGES[-1][1] == ("Folder triage stopped early: disk vanished. The 2 file(s) triaged until then are "
                                  "listed; see the log for details.")
    assert bn.MESSAGES[-1][2] == bn.MessageBoxIcon.ErrorIcon
    _, markdown, _ = task.bv.reports[-1]
    assert "The run stopped early (RuntimeError\\: disk vanished)" in markdown
    assert batch_env.last_batch() is task.result


def test_headless_stopped_runs_log_without_a_dialog(batch_env, tmp_path, monkeypatch):
    _folder(tmp_path, 1)

    def broken(self):
        raise OSError("walk failed")

    monkeypatch.setattr(batch_env.BatchTask, "_files", broken)
    task = batch_env.BatchTask(object(), str(tmp_path), batch_env.read_config(), show=False)
    task.start()
    assert task.rows == [] and task.result.failure == "OSError: walk failed"
    assert bn.MESSAGES == []
    assert any("stopped early" in entry[1] for entry in bn.LOG if entry[0] == "info")


def test_a_failing_render_keeps_the_result_for_export_and_is_shown(batch_env, tmp_path, monkeypatch):
    _folder(tmp_path, 2)

    def broken(result):
        raise ValueError("bad table")

    monkeypatch.setattr(batch_env, "batch_to_markdown", broken)
    bn.UI_ENABLED = True
    view = bn.BinaryView(b"")
    task = batch_env.BatchTask(view, str(tmp_path), batch_env.read_config())
    task.start()
    assert len(task.rows) == 3 and batch_env.last_batch() is task.result
    assert view.reports == []
    assert bn.MESSAGES[-1][1] == ("Folder triage of 3 file(s) finished, but its summary could not be shown: "
                                  "ValueError: bad table. The results can still be saved with Export folder "
                                  "triage; see the log for details.")
    assert bn.MESSAGES[-1][2] == bn.MessageBoxIcon.ErrorIcon
    assert any(entry[0] == "error" and "summary of the batch triage" in entry[1] and "ValueError" in entry[1]
               for entry in bn.LOG)
    assert batch_env._has_batch(view)


def test_a_failing_report_window_logs_the_plain_text_table(batch_env, tmp_path, monkeypatch):
    _folder(tmp_path, 1)
    view = bn.BinaryView(b"")

    def refuse(*args):
        raise RuntimeError("no report window")

    monkeypatch.setattr(view, "show_markdown_report", refuse, raising=False)
    bn.UI_ENABLED = True
    task = batch_env.BatchTask(view, str(tmp_path), batch_env.read_config())
    task.start()
    _, text = task.render()
    assert any(entry[0] == "info" and entry[1] == text for entry in bn.LOG)
    assert "RuntimeError: no report window" in bn.MESSAGES[-1][1]
    assert batch_env.last_batch() is task.result


def test_a_failing_result_build_reports_that_nothing_was_kept(batch_env, tmp_path, monkeypatch):
    _folder(tmp_path, 1)

    def broken(*args, **kwargs):
        raise TypeError("result build failed")

    monkeypatch.setattr(batch_env, "BatchResult", broken)
    task = batch_env.BatchTask(object(), str(tmp_path), batch_env.read_config(), show=False)
    task.start()
    assert task.result is None and batch_env.last_batch() is None
    assert bn.MESSAGES == []
    assert any(entry[0] == "error" and "No summary was kept for export" in entry[1] for entry in bn.LOG)


def test_the_signature_warning_survives_a_failing_summary(batch_env, tmp_path, monkeypatch):
    _folder(tmp_path, 1)
    monkeypatch.setattr(batch_env.adapter, "load_user_signatures", lambda path: (None, "Signature file is broken"))

    def broken(result):
        raise ValueError("bad table")

    monkeypatch.setattr(batch_env, "batch_to_markdown", broken)
    bn.UI_ENABLED = True
    task = batch_env.BatchTask(bn.BinaryView(b""), str(tmp_path), batch_env.read_config())
    task.start()
    assert bn.MESSAGES[-2][2] == bn.MessageBoxIcon.ErrorIcon
    assert bn.MESSAGES[-1][2] == bn.MessageBoxIcon.WarningIcon
    assert "signature file is broken" in bn.MESSAGES[-1][1]


def test_cancelled_runs_are_marked(batch_env, tmp_path):
    _folder(tmp_path)
    bn.BackgroundTaskThread.auto_cancel_after = 2
    task = batch_env.BatchTask(object(), str(tmp_path), batch_env.read_config(), show=False)
    task.start()
    assert task.result.cancelled and "cancelled" in task.result.status()


# -- export ------------------------------------------------------------------------------

def test_export_needs_a_folder_run(batch_env):
    _, pe = _views(_sample())
    assert not batch_env._has_batch(pe)
    bn.UI_ENABLED = True
    assert batch_env.cmd_export_batch(pe) is None
    assert bn.MESSAGES[-1][1] == "No folder has been triaged in this session. Run 'Triage folder...' first."


@pytest.mark.parametrize("name, kind", [("summary.csv", "csv"), ("summary.json", "json"), ("summary.md", "markdown"),
                                        ("summary", "csv")])
def test_export_writes_the_chosen_format(batch_env, tmp_path, name, kind):
    (tmp_path / "in").mkdir()
    folder = _folder(tmp_path / "in")
    _, pe = _views(_sample())
    bn.queue_response("directory", str(folder))
    batch_env.cmd_batch(pe)
    assert batch_env._has_batch(pe)
    target = tmp_path / name
    bn.queue_response("save_filename", str(target))
    written = batch_env.cmd_export_batch(pe)
    expected = str(target) + (".csv" if not os.path.splitext(name)[1] else "")
    assert written == expected and os.path.isfile(expected)
    text = open(expected, encoding="utf-8").read()
    if kind == "csv":
        rows = list(csv.reader(io.StringIO(text)))
        assert rows[0][:2] == ["score", "file"] and len(rows) == 5
    elif kind == "json":
        assert len(json.loads(text)["files"]) == 4
    else:
        assert text.startswith("# PE Triage of ")
    assert any(f"wrote the folder triage summary ({kind}, 4 file(s))" in entry[1] for entry in bn.LOG)


def test_export_cancel_and_write_errors(batch_env, tmp_path):
    _folder(tmp_path)
    _, pe = _views(_sample())
    bn.queue_response("directory", str(tmp_path))
    batch_env.cmd_batch(pe)
    assert batch_env.cmd_export_batch(pe) is None  # the save dialog was cancelled
    bn.UI_ENABLED = True
    bn.queue_response("save_filename", str(tmp_path / "missing" / "out.csv"))
    assert batch_env.cmd_export_batch(pe) is None
    assert bn.MESSAGES[-1][1].startswith("Could not write ")
    bn.queue_response("save_filename", str(tmp_path / "bytes.json").encode())
    assert batch_env.cmd_export_batch(pe).endswith("bytes.json")


def test_the_export_command_is_registered(batch_env):
    names = [entry[1] for entry in batch_env.COMMANDS]
    assert "PE Triage\\Export folder triage..." in names


# -- user signature file ------------------------------------------------------------------------------

def test_signature_file_setting_has_a_file_picker(plugin_env):
    properties = dict(plugin_env.SETTINGS)["pe_triage.signatureFile"]
    assert properties["uiSelectionAction"] == "file"
    assert bn.Settings.schema["pe_triage.signatureFile"]["uiSelectionAction"] == "file"  # registered as such


def test_an_unloadable_signature_file_is_shown_after_a_manual_run(plugin_env, tmp_path):
    bn.UI_ENABLED = True
    bn.Settings().set_string("pe_triage.signatureFile", str(tmp_path / "missing.txt"))
    _, pe = _views(_sample())
    task = plugin_env.cmd_triage(pe)
    assert task.report is not None and "was not loaded" in task.signature_problem
    title, text, icon = bn.MESSAGES[-1]
    assert icon == bn.MessageBoxIcon.WarningIcon
    assert text.startswith(f"The user signature file {str(tmp_path / 'missing.txt')!r} was not loaded: ")
    assert "Triage used only the built-in identifiers" in text
    assert "was not loaded" in task.report.user_signatures


def test_signature_problems_of_automatic_runs_are_only_logged(plugin_env, tmp_path):
    bn.UI_ENABLED = True
    bn.Settings().set_string("pe_triage.signatureFile", str(tmp_path / "missing.txt"))
    _, pe = _views(_sample())
    plugin_env.TriageTask(pe, plugin_env.read_config(), show=False).start()
    assert bn.MESSAGES == []
    assert any("was not loaded" in entry[1] for entry in bn.LOG if entry[0] == "warn")


def test_a_valid_signature_file_gives_no_warning(plugin_env, tmp_path):
    path = tmp_path / "userdb.txt"
    path.write_text("[Mine]\nsignature = C3\nep_only = true\n", encoding="utf-8")
    bn.UI_ENABLED = True
    bn.Settings().set_string("pe_triage.signatureFile", str(path))
    _, pe = _views(_sample())
    task = plugin_env.cmd_triage(pe)
    assert task.signature_problem == "" and all(icon != bn.MessageBoxIcon.WarningIcon for _, _, icon in bn.MESSAGES)


def test_folder_runs_warn_about_the_signature_file(batch_env, tmp_path):
    _folder(tmp_path, 1)
    bn.UI_ENABLED = True
    bn.Settings().set_string("pe_triage.signatureFile", str(tmp_path / "missing.txt"))
    task = batch_env.BatchTask(bn.BinaryView(b""), str(tmp_path), batch_env.read_config())
    task.start()
    assert "was not loaded" in task.signature_problem
    assert bn.MESSAGES[-1][2] == bn.MessageBoxIcon.WarningIcon
    _, markdown, _ = task.bv.reports[-1]
    assert "User signatures: user signature file" in markdown
