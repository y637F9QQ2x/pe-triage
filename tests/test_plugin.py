from __future__ import annotations

import json
import os

import pytest

import binaryninja as bn
from pe_builder import PEBuilder
from pe_triage import bn_adapter as adapter
from pe_triage.core.anomalies import DEFAULT_ENTROPY_THRESHOLD
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.serialize import report_from_json


def _views(data: bytes):
    info = parse_pe(data)
    raw = bn.BinaryView(data, view_type="Raw", filename=r"C:\samples\sample.exe")
    pe = bn.BinaryView(bytes(info.optional_header.size_of_image), start=info.image_base, view_type="PE",
                       parent_view=raw)
    return raw, pe


def _sample() -> bytes:
    return PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])], tls_callbacks=[0x1004]).build().bytes()


def test_settings_register_cleanly(plugin_env):
    assert bn.Settings.groups == {"pe_triage": "PE Triage"}
    assert set(bn.Settings.schema) == {key for key, _ in plugin_env.SETTINGS}
    assert bn.Settings.rejected == []
    for key, properties in plugin_env.SETTINGS:
        assert key.startswith("pe_triage.")
        assert properties["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"]


def test_config_defaults_and_clamping(plugin_env):
    config = plugin_env.read_config()
    assert config == plugin_env.Config()
    assert config.entropy_threshold == DEFAULT_ENTROPY_THRESHOLD
    assert config.max_bytes == 256 * 1024 * 1024
    assert config.options == adapter.AnnotateOptions(True, True)
    settings = bn.Settings()
    settings.set_bool("pe_triage.addComments", False)
    settings.set_bool("pe_triage.defineTlsCallbacks", False)
    settings.set_double("pe_triage.entropyThreshold", 9.5)
    settings.set_integer("pe_triage.maxFileSizeMiB", 99999)
    settings.set_bool("pe_triage.runOnOpen", True)
    config = plugin_env.read_config()
    assert (config.add_comments, config.define_tls, config.run_on_open) == (False, False, True)
    assert config.entropy_threshold == 8.0
    assert config.max_bytes == 4096 * 1024 * 1024
    settings.set_double("pe_triage.entropyThreshold", float("nan"))
    settings.set_integer("pe_triage.maxFileSizeMiB", 0)
    config = plugin_env.read_config()
    assert config.entropy_threshold == DEFAULT_ENTROPY_THRESHOLD
    assert config.max_bytes == 1024 * 1024


def test_config_without_registered_settings_or_with_a_broken_backend():
    from pe_triage import plugin

    assert plugin.read_config() == plugin.Config()
    plugin._register_settings()
    bn.Settings.fail_reads = True
    assert plugin.read_config() == plugin.Config()
    assert any("could not read setting" in entry[1] for entry in bn.LOG)


def test_triage_command_in_the_ui(plugin_env):
    bn.UI_ENABLED = True
    raw, pe = _views(_sample())
    task = plugin_env.cmd_triage(pe)
    assert task.finished and task.error is None
    assert task.report is not None and task.report.ok
    assert pe.reports and pe.reports[-1][0] == "PE Triage: sample.exe"
    assert adapter.load_state(pe).report == task.report
    assert task.progress_history[0] == "PE Triage: reading the file"
    assert any("sample.exe: anomaly score" in entry[1] and "1 name(s) and 2 tag(s) added" in entry[1]
               for entry in bn.LOG if entry[0] == "info")


def test_triage_command_headless(plugin_env):
    _, pe = _views(_sample())
    task = plugin_env.cmd_triage(pe)
    assert task.report is not None and pe.reports == []


def test_triage_respects_the_settings(plugin_env):
    bn.Settings().set_bool("pe_triage.addComments", False)
    bn.Settings().set_bool("pe_triage.defineTlsCallbacks", False)
    _, pe = _views(_sample())
    plugin_env.cmd_triage(pe)
    assert pe.comments == {} and pe.functions == []


def test_triage_of_a_file_over_the_size_limit(plugin_env):
    bn.UI_ENABLED = True
    bn.Settings().set_integer("pe_triage.maxFileSizeMiB", 1)
    data = PEBuilder(overlay=b"\x00" * (1024 * 1024 + 1)).build().bytes()
    _, pe = _views(data)
    task = plugin_env.cmd_triage(pe)
    assert task.report is None and "above the limit of 1 MiB" in task.error
    assert bn.MESSAGES and "Cannot triage this file" in bn.MESSAGES[-1][1]
    assert "Maximum file size (MiB)" in bn.MESSAGES[-1][1]
    assert adapter.STATE_KEY not in pe.metadata


def test_triage_failures_are_logged(plugin_env, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(adapter, "run_triage", broken)
    _, pe = _views(_sample())
    task = plugin_env.cmd_triage(pe)
    assert "RuntimeError: boom" in task.error
    assert any("triage failed" in entry[1] for entry in bn.LOG if entry[0] == "error")


def test_triage_can_be_cancelled(plugin_env):
    bn.BackgroundTaskThread.auto_cancel_after = 1
    _, pe = _views(_sample())
    task = plugin_env.cmd_triage(pe)
    assert task.cancelled and task.report is None
    assert adapter.STATE_KEY not in pe.metadata
    assert any(entry[1] == "triage cancelled; nothing was changed" for entry in bn.LOG)


def test_show_report_command(plugin_env):
    _, pe = _views(_sample())
    assert plugin_env.cmd_show_report(pe) is None
    assert any("No stored PE Triage report" in entry[1] for entry in bn.LOG)
    plugin_env.cmd_triage(pe)
    report = plugin_env.cmd_show_report(pe)
    assert report is not None
    assert any(entry[1].startswith("PE Triage: sample.exe") for entry in bn.LOG)  # headless: logged as text
    bn.UI_ENABLED = True
    plugin_env.cmd_show_report(pe)
    assert pe.reports[-1][0] == "PE Triage: sample.exe"
    bn.UI_ENABLED = True
    _, other = _views(_sample())
    plugin_env.cmd_show_report(other)
    assert bn.MESSAGES[-1][2] == bn.MessageBoxIcon.InformationIcon


def test_export_command(plugin_env, tmp_path):
    _, pe = _views(_sample())
    assert plugin_env.cmd_export_json(pe) is None
    plugin_env.cmd_triage(pe)
    assert plugin_env.cmd_export_json(pe) is None  # the save dialog was cancelled
    assert bn.PROMPTS[-1] == ("save_filename", "Export PE triage report")
    target = tmp_path / "out.json"
    bn.queue_response("save_filename", str(target))
    assert plugin_env.cmd_export_json(pe) == str(target)
    text = target.read_text(encoding="utf-8")
    assert report_from_json(text) == adapter.load_state(pe).report
    assert json.loads(text)["file_name"] == "sample.exe"
    assert [name for name in os.listdir(tmp_path)] == ["out.json"]  # no temporary files left behind
    second = tmp_path / "second.json"
    bn.queue_response("save_filename", str(second).encode())
    assert plugin_env.cmd_export_json(pe) == str(second)
    bn.queue_response("save_filename", str(tmp_path / "missing" / "x.json"))
    assert plugin_env.cmd_export_json(pe) is None
    assert any("Could not write" in entry[1] for entry in bn.LOG if entry[0] == "error")


def test_a_failed_export_write_is_reported_and_leaves_no_temporary_files(plugin_env, tmp_path, monkeypatch):
    _, pe = _views(_sample())
    plugin_env.cmd_triage(pe)
    target = str(tmp_path / "out.json")
    real_open = open

    def failing_open(path, *args, **kwargs):
        if str(path) == target:
            raise OSError("disk full")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", failing_open)
    bn.queue_response("save_filename", target)
    assert plugin_env.cmd_export_json(pe) is None
    assert any(entry[0] == "error" and "Could not write" in entry[1] and "disk full" in entry[1] for entry in bn.LOG)
    assert os.listdir(tmp_path) == []  # no temporary files left behind
    assert not [name for name in os.listdir(tmp_path) if name.startswith(".pe-triage-") and name.endswith(".tmp")]


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_exported_files_follow_the_umask(plugin_env, tmp_path):
    _, pe = _views(_sample())
    plugin_env.cmd_triage(pe)
    target = tmp_path / "out.json"
    bn.queue_response("save_filename", str(target))
    assert plugin_env.cmd_export_json(pe) == str(target)
    mask = os.umask(0)
    os.umask(mask)
    assert target.stat().st_mode & 0o777 == 0o666 & ~mask  # not the 0600 of a temporary file


@pytest.mark.parametrize(
    "stored, expected",
    [("..\\..\\evil.exe", "evil.pe-triage.json"), ("/etc/passwd", "passwd.pe-triage.json"),
     ("C:\\x\\a.exe", "a.pe-triage.json"), ("", "report.pe-triage.json"), ("sample.exe", "sample.pe-triage.json")],
)
def test_the_suggested_export_name_is_a_plain_file_name(plugin_env, stored, expected):
    from dataclasses import replace

    from pe_triage.core.serialize import TriageState

    _, pe = _views(_sample())
    plugin_env.cmd_triage(pe)
    state = adapter.load_state(pe)
    adapter.save_state(pe, TriageState(replace(state.report, file_name=stored)))
    assert plugin_env.cmd_export_json(pe) is None  # the dialog is cancelled
    assert bn.SAVE_DEFAULTS[-1] == expected


def test_control_characters_never_reach_the_suggested_export_name(plugin_env):
    from dataclasses import replace

    from pe_triage.core.serialize import TriageState

    _, pe = _views(_sample())
    plugin_env.cmd_triage(pe)
    state = adapter.load_state(pe)
    adapter.save_state(pe, TriageState(replace(state.report, file_name="\x00\x1b.exe")))
    plugin_env.cmd_export_markdown(pe)
    suggested = bn.SAVE_DEFAULTS[-1]
    assert suggested.endswith(".pe-triage.md") and suggested.isprintable()
    assert not any(char in suggested for char in '<>:"|?*/\\')


def test_clear_command(plugin_env):
    _, pe = _views(_sample())
    plugin_env.cmd_triage(pe)
    assert pe.comments
    result = plugin_env.cmd_clear(pe)
    assert result.comments == 2 and result.tags == 2
    assert pe.comments == {} and pe.tags == {} and adapter.STATE_KEY not in pe.metadata


def test_commands_are_wrapped_and_validated(plugin_env, monkeypatch):
    plugin_env._register_commands()
    raw, pe = _views(_sample())
    other = bn.BinaryView(b"\x7fELF" + b"\x00" * 60, view_type="ELF")
    by_name = {command.name.split("\\")[-1]: command for command in bn.PluginCommand.registered}
    for command in bn.PluginCommand.registered:
        assert command.is_valid(None) is False
        assert command.is_valid(object()) is False or command.name.endswith("Triage folder...")
        assert command.description
    # Triage file: PE views and views of files that start with MZ
    triage_file = by_name["Triage file"].is_valid
    assert triage_file(pe) and triage_file(raw) and not triage_file(other)
    # commands that need a stored report are enabled once one exists
    stored = [by_name[name].is_valid for name in ("Show stored report", "Export report as JSON...",
                                                  "Export report as Markdown...", "Clear annotations...")]
    assert not any(check(pe) for check in stored)
    plugin_env.cmd_triage(pe)
    assert all(check(pe) for check in stored)
    assert by_name["Triage folder..."].is_valid(other)
    bn.UI_ENABLED = True

    def broken(bv):
        raise RuntimeError("unexpected")

    wrapped = plugin_env._safe(broken)
    assert wrapped(object()) is None
    assert bn.MESSAGES[-1][1] == "PE Triage command failed: unexpected. See the log for details."
    assert bn.MESSAGES[-1][2] == bn.MessageBoxIcon.ErrorIcon
    assert any("broken failed" in entry[1] and "RuntimeError" in entry[1] for entry in bn.LOG)


def test_triage_on_open(plugin_env):
    _, pe = _views(_sample())
    plugin_env._on_initial_analysis(pe)
    assert adapter.STATE_KEY not in pe.metadata  # disabled by default
    bn.Settings().set_bool("pe_triage.runOnOpen", True)
    bn.UI_ENABLED = True
    plugin_env._on_initial_analysis(pe)
    assert adapter.STATE_KEY in pe.metadata
    assert pe.reports == []  # no report tab for automatic runs
    started = len(bn.BackgroundTaskThread.started)
    plugin_env._on_initial_analysis(pe)  # already triaged
    assert len(bn.BackgroundTaskThread.started) == started
    raw = bn.BinaryView(_sample(), view_type="Raw")
    plugin_env._on_initial_analysis(raw)
    assert adapter.STATE_KEY not in raw.metadata


def test_only_one_triage_run_per_binary_at_a_time(plugin_env, monkeypatch):
    _, pe = _views(_sample())
    key = plugin_env._view_key(pe)
    assert key == ("session", pe.file.session_id)
    assert plugin_env._view_key(pe.parent_view) == key  # every view of the file shares the claim
    monkeypatch.setattr(plugin_env, "_IN_FLIGHT", {key})  # a run of this binary is in progress
    bn.UI_ENABLED = True
    assert plugin_env.cmd_triage(pe) is None
    assert bn.MESSAGES[-1][1] == "PE Triage is already running for this binary."
    assert bn.BackgroundTaskThread.started == []
    bn.Settings().set_bool("pe_triage.runOnOpen", True)
    plugin_env._on_initial_analysis(pe)
    assert bn.BackgroundTaskThread.started == [] and adapter.STATE_KEY not in pe.metadata
    plugin_env._IN_FLIGHT.clear()
    task = plugin_env.cmd_triage(pe)
    assert task is not None and task.report is not None
    assert plugin_env._IN_FLIGHT == set()  # released when the run ended
    assert plugin_env.cmd_triage(pe) is not None  # so the next run starts


def test_the_claim_is_released_when_a_run_fails_or_does_not_start(plugin_env, monkeypatch):
    _, pe = _views(_sample())
    monkeypatch.setattr(plugin_env, "_IN_FLIGHT", set())

    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(adapter, "run_triage", broken)
    assert "RuntimeError: boom" in plugin_env.cmd_triage(pe).error
    assert plugin_env._IN_FLIGHT == set()

    def refuse(self):
        raise RuntimeError("no thread")

    monkeypatch.setattr(plugin_env.TriageTask, "start", refuse)
    with pytest.raises(RuntimeError):
        plugin_env.cmd_triage(pe)
    assert plugin_env._IN_FLIGHT == set()
    assert plugin_env._view_key(object())[0] == "object"  # no file metadata: the object itself


def test_triage_on_open_never_raises(plugin_env, monkeypatch):
    def broken():
        raise RuntimeError("settings unavailable")

    monkeypatch.setattr(plugin_env, "read_config", broken)
    plugin_env._on_initial_analysis(object())
    assert any("automatic triage failed to start" in entry[1] for entry in bn.LOG)


def test_failed_setting_registration_is_logged(monkeypatch):
    from pe_triage import plugin

    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert sum("could not register setting" in entry[1] for entry in bn.LOG) == len(plugin.SETTINGS)
