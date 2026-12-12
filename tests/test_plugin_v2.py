"""Error feedback, confirmation, Markdown export, the folder command and the new settings."""

from __future__ import annotations

import json
import os

import pytest

import binaryninja as bn
from pe_builder import PEBuilder, SectionSpec
from pe_triage import bn_adapter as adapter
from pe_triage.core.pe_parser import parse_pe


def _views(data: bytes):
    info = parse_pe(data)
    raw = bn.BinaryView(data, view_type="Raw", filename=r"C:\samples\sample.exe")
    pe = bn.BinaryView(bytes(info.optional_header.size_of_image), start=info.image_base, view_type="PE",
                       parent_view=raw)
    return raw, pe


def _sample() -> bytes:
    return PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])], tls_callbacks=[0x1004]).build().bytes()


def test_new_settings(plugin_env, tmp_path):
    config = plugin_env.read_config()
    assert config.add_tags and config.signature_file == ""
    assert config.options == adapter.AnnotateOptions(True, True, True)
    bn.Settings().set_bool("pe_triage.addTags", False)
    bn.Settings().set_string("pe_triage.signatureFile", str(tmp_path / "x.txt"))
    config = plugin_env.read_config()
    assert not config.add_tags and config.signature_file.endswith("x.txt")
    descriptions = dict(plugin_env.SETTINGS)
    assert "the database is modified" in descriptions["pe_triage.runOnOpen"]["description"]
    assert "comments, tags, TLS functions and names" in descriptions["pe_triage.runOnOpen"]["description"]


def test_unexpected_failures_are_shown_for_manual_runs_only(plugin_env, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(adapter, "run_triage", broken)
    bn.UI_ENABLED = True
    _, pe = _views(_sample())
    task = plugin_env.cmd_triage(pe)
    assert "RuntimeError: boom" in task.error
    assert bn.MESSAGES[-1][1] == "Triage failed: boom. See the log for details."
    assert bn.MESSAGES[-1][2] == bn.MessageBoxIcon.ErrorIcon
    bn.MESSAGES.clear()
    plugin_env.TriageTask(pe, plugin_env.read_config(), show=False).start()
    assert bn.MESSAGES == []


def test_input_errors_of_automatic_runs_are_logged_without_a_dialog(plugin_env):
    bn.UI_ENABLED = True
    bn.Settings().set_bool("pe_triage.runOnOpen", True)
    bn.Settings().set_integer("pe_triage.maxFileSizeMiB", 1)
    data = PEBuilder(overlay=b"\x00" * (1024 * 1024 + 1)).build().bytes()
    _, pe = _views(data)
    plugin_env._on_initial_analysis(pe)
    assert bn.MESSAGES == []
    assert any("Cannot triage this file" in entry[1] for entry in bn.LOG if entry[0] == "error")


def test_unreadable_stored_reports_say_why(plugin_env):
    bn.UI_ENABLED = True
    _, pe = _views(_sample())
    pe.metadata[adapter.STATE_KEY] = "{broken"
    assert plugin_env.cmd_show_report(pe) is None
    assert bn.MESSAGES[-1][1].startswith("The stored PE Triage report could not be read (invalid JSON")
    assert bn.MESSAGES[-1][1].endswith("Run 'Triage file' again.")


def test_headless_show_report_logs_view_addresses(plugin_env):
    _, pe = _views(_sample())
    plugin_env.cmd_triage(pe)
    plugin_env.cmd_show_report(pe)
    text = [entry[1] for entry in bn.LOG if entry[1].startswith("PE Triage: sample.exe")][-1]
    assert "Annotations applied: Comments:" in text


def test_markdown_export(plugin_env, tmp_path):
    _, pe = _views(_sample())
    plugin_env.cmd_triage(pe)
    target = tmp_path / "report.md"
    bn.queue_response("save_filename", str(target))
    assert plugin_env.cmd_export_markdown(pe) == str(target)
    assert bn.PROMPTS[-1] == ("save_filename", "Export PE triage report as Markdown")
    assert target.read_text(encoding="utf-8").startswith("# PE Triage: sample\\.exe")
    assert plugin_env.cmd_export_markdown(bn.BinaryView(b"MZ")) is None  # nothing stored


def test_clear_asks_first_and_reports_what_it_did(plugin_env):
    _, pe = _views(_sample())
    bn.UI_ENABLED = True
    assert plugin_env.cmd_clear(pe) is None
    assert bn.MESSAGES[-1][1] == "Nothing to clear: this binary has no stored PE Triage report."
    plugin_env.cmd_triage(pe)
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin_env.cmd_clear(pe) is None
    assert adapter.STATE_KEY in pe.metadata and pe.comments
    assert bn.MESSAGES[-1][2] == bn.MessageBoxIcon.QuestionIcon
    result = plugin_env.cmd_clear(pe)  # the fake answers Yes to yes/no questions by default
    assert result.had_state and adapter.STATE_KEY not in pe.metadata
    assert bn.MESSAGES[-1][1] == "Removed PE Triage lines from 2 comment(s), 2 tag(s) and the stored report."


def test_folder_triage(plugin_env, tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.exe").write_bytes(_sample())
    (tmp_path / "sub" / "b.dll").write_bytes(PEBuilder(dll=True, sections=[SectionSpec(b"UPX0", b"\xc3")]).build().bytes())
    (tmp_path / "notes.txt").write_text("not a PE file", encoding="utf-8")
    (tmp_path / "fake.exe").write_bytes(b"MZ" + b"\x00" * 10)
    bn.UI_ENABLED = True
    _, pe = _views(_sample())
    assert plugin_env.cmd_batch(pe) is None  # the folder dialog was cancelled
    bn.queue_response("directory", str(tmp_path))
    task = plugin_env.cmd_batch(pe)
    assert {relative for relative, _ in task.rows} == {"sub" + os.sep + "b.dll", "a.exe", "fake.exe"}
    scores = [report.score for _, report in task.rows]
    assert scores == sorted(scores, reverse=True)
    title, markdown, plain = pe.reports[-1]
    assert title == f"PE Triage: {tmp_path.name}"
    assert "3 PE file(s), sorted by anomaly score; 0 file(s) skipped." in markdown
    assert "UPX" in markdown and "smaller than a DOS header" in markdown
    assert pe.metadata == {}  # the folder command never touches the database
    bn.queue_response("directory", str(tmp_path / "a.exe"))
    assert plugin_env.cmd_batch(pe) is None
    assert "is not a folder" in bn.MESSAGES[-1][1]


def test_folder_triage_limits_and_cancellation(plugin_env, tmp_path, monkeypatch):
    for index in range(3):
        (tmp_path / f"{index}.exe").write_bytes(_sample())
    bn.Settings().set_integer("pe_triage.maxFileSizeMiB", 1)
    (tmp_path / "!big.exe").write_bytes(b"MZ" + b"\x00" * (1024 * 1024 + 10))  # sorted first
    monkeypatch.setattr(plugin_env, "MAX_BATCH_FILES", 3)
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    examined = [row for row in task.skipped if "not examined" not in row[1]]
    assert len(task.rows) + len(examined) == 3  # the three examined files are all accounted for
    assert [row for row in task.skipped if "not examined" in row[1]] == [
        ("2.exe", "not examined: the folder holds more than 3 files (this and later files were skipped)")]
    assert any("larger than the size limit" in reason for _, reason in task.skipped)
    assert any(entry[1].startswith(f"PE Triage of {tmp_path}") for entry in bn.LOG)
    bn.BackgroundTaskThread.auto_cancel_after = 1
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    assert task.rows == [] and any("batch triage cancelled" in entry[1] for entry in bn.LOG)


def test_folder_triage_reports_unreadable_files(plugin_env, tmp_path, monkeypatch):
    (tmp_path / "a.exe").write_bytes(_sample())
    real_open = open

    def failing_open(path, *args, **kwargs):
        if str(path).endswith("a.exe"):
            raise PermissionError("denied")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", failing_open)
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    assert task.skipped == [("a.exe", "denied")]
    markdown, _ = task.render()
    assert "| - | a\\.exe | skipped: denied |" in markdown


def test_truncated_folders_say_so_in_every_export(plugin_env, tmp_path, monkeypatch):
    from pe_triage.core.batch import render_batch

    for index in range(3):
        (tmp_path / f"{index}.exe").write_bytes(_sample())
    monkeypatch.setattr(plugin_env, "MAX_BATCH_FILES", 2)
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    marker = "not examined: the folder holds more than 2 files (this and later files were skipped)"
    assert task.skipped == [("2.exe", marker)] and len(task.rows) == 2
    assert marker in render_batch(task.result, "csv")
    assert {"path": "2.exe", "reason": marker} in json.loads(render_batch(task.result, "json"))["skipped"]
    monkeypatch.setattr(plugin_env, "MAX_BATCH_FILES", 3)  # exactly at the limit: nothing is marked
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    assert task.skipped == [] and len(task.rows) == 3


def test_unreadable_subfolders_are_listed(plugin_env, tmp_path, monkeypatch):
    (tmp_path / "a.exe").write_bytes(_sample())
    real_walk = os.walk

    def walk(top, onerror=None, **kwargs):
        error = PermissionError(13, "Permission denied", os.path.join(str(top), "locked"))
        if onerror is not None:
            onerror(error)
        yield from real_walk(top, onerror=onerror, **kwargs)

    monkeypatch.setattr(plugin_env.os, "walk", walk)
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    assert task.skipped == [("locked", "folder not read: Permission denied")]
    assert [relative for relative, _ in task.rows] == ["a.exe"]


def test_cancelling_a_folder_run_stops_inside_the_current_file(plugin_env, tmp_path):
    for index in range(2):
        (tmp_path / f"{index}.exe").write_bytes(_sample())
    bn.BackgroundTaskThread.auto_cancel_after = 1  # cancelled once the first file's progress line is set
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    assert task.rows == [] and task.cancelled_early  # the first file's triage was stopped, not finished
    assert not any("triage failed" in reason for _, reason in task.skipped)
    assert task.result.cancelled
    assert any(entry[1] == "batch triage cancelled after 0 file(s)" for entry in bn.LOG)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes need POSIX")
def test_folder_runs_skip_files_that_are_not_regular(plugin_env, tmp_path):
    import threading

    (tmp_path / "a.exe").write_bytes(_sample())
    os.mkfifo(str(tmp_path / "b.pipe"))  # opening it for reading would block until a writer appears
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    thread = threading.Thread(target=task.start, daemon=True)
    thread.start()
    thread.join(timeout=20)
    assert not thread.is_alive()
    assert [relative for relative, _ in task.rows] == ["a.exe"] and task.skipped == []


def test_files_that_grow_past_the_limit_are_not_read_whole(plugin_env, tmp_path, monkeypatch):
    import stat as stat_module

    bn.Settings().set_integer("pe_triage.maxFileSizeMiB", 1)
    big = tmp_path / "big.exe"
    big.write_bytes(b"MZ" + b"\x00" * (2 * 1024 * 1024))
    real_stat = os.stat

    def small_stat(path, *args, **kwargs):
        if os.path.abspath(str(path)) == os.path.abspath(str(big)):
            return os.stat_result((stat_module.S_IFREG | 0o644, 0, 0, 1, 0, 0, 100, 0, 0, 0))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(plugin_env.os, "stat", small_stat)
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    assert task.rows == [] and task.skipped == [("big.exe", "larger than the size limit")]


def test_bytes_paths_from_dialogs(plugin_env, tmp_path):
    (tmp_path / "a.exe").write_bytes(_sample())
    _, pe = _views(_sample())
    bn.queue_response("directory", str(tmp_path).encode())
    task = plugin_env.cmd_batch(pe)
    assert len(task.rows) == 1
    assert json.loads(json.dumps([report.sha256 for _, report in task.rows]))
