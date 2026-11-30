"""Error feedback, confirmation, Markdown export, the folder command and the new settings."""

from __future__ import annotations

import json
import os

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
    assert len(task.rows) + len(task.skipped) == 3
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


def test_bytes_paths_from_dialogs(plugin_env, tmp_path):
    (tmp_path / "a.exe").write_bytes(_sample())
    _, pe = _views(_sample())
    bn.queue_response("directory", str(tmp_path).encode())
    task = plugin_env.cmd_batch(pe)
    assert len(task.rows) == 1
    assert json.loads(json.dumps([report.sha256 for _, report in task.rows]))
