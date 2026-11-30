from __future__ import annotations

import json

import pytest

import binaryninja as bn
from pe_builder import PEBuilder
from pe_triage import bn_adapter as adapter
from pe_triage.core.annotate import COMMENT_PREFIX
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.report import triage
from pe_triage.core.serialize import TriageState, state_to_json

NOW = 1_800_000_000


def _image(**options) -> bytes:
    defaults = dict(imports=[("KERNEL32.dll", ["ExitProcess"])], tls_callbacks=[0x1004, 0x1010])
    defaults.update(options)
    return PEBuilder(**defaults).build().bytes()


def _views(data: bytes, base=None, filename=r"C:\samples\sample.exe", original=None):
    info = parse_pe(data)
    raw = bn.BinaryView(data, start=0, view_type="Raw", filename=filename, original_filename=original)
    start = info.image_base if base is None else base
    pe = bn.BinaryView(bytes(info.optional_header.size_of_image), start=start, view_type="PE", parent_view=raw,
                       image_base=start)
    return raw, pe


def test_logging_goes_through_binary_ninja():
    for level in ("debug", "info", "warn", "error", "other"):
        adapter.log(level, f"{level} message")
    assert [entry[0] for entry in bn.LOG] == ["debug", "info", "warn", "error", "info"]
    assert all(entry[2] == adapter.LOGGER_NAME for entry in bn.LOG)


def test_reading_the_file_behind_a_view():
    data = _image()
    raw, pe = _views(data)
    assert adapter.raw_view(pe) is raw
    assert adapter.raw_view(raw) is raw
    assert adapter.read_file_bytes(pe) == data
    assert adapter.read_file_bytes(raw) == data
    with pytest.raises(adapter.TriageInputError, match=r"above the limit of 100 bytes \(Settings > PE Triage > "
                                                       r"Maximum file size \(MiB\)\)"):
        adapter.read_file_bytes(pe, max_bytes=100)
    with pytest.raises(adapter.TriageInputError, match="no file data"):
        adapter.read_file_bytes(bn.BinaryView(b""))
    raw.fail_reads = True
    with pytest.raises(adapter.TriageInputError, match="only 0 of"):
        adapter.read_file_bytes(pe)


def test_file_names():
    _, pe = _views(_image(), filename=r"C:\db\sample.bndb", original=r"C:\samples\evil.exe")
    assert adapter.file_name(pe) == "evil.exe"
    _, pe = _views(_image(), filename="/tmp/x/plain.dll")
    assert adapter.file_name(pe) == "plain.dll"
    assert adapter.file_name(object()) == ""


def test_view_addresses_follow_rebasing():
    data = _image()
    report = triage(data, now=NOW)
    raw, pe = _views(data)
    assert adapter.is_pe_view(pe) and not adapter.is_pe_view(raw)
    assert adapter.view_address(pe, report, report.entry_va) == report.entry_va
    assert adapter.view_address(raw, report, report.entry_va) is None
    assert adapter.view_address(pe, report, report.image_base - 0x100000) is None
    assert adapter.view_address(pe, report, 0x7FFFFFFF00) is None
    _, rebased = _views(data, base=0x10000000)
    assert adapter.view_address(rebased, report, report.entry_va) == 0x10000000 + report.entry_point


def test_apply_report_annotates_entry_and_tls_callbacks():
    data = _image()
    report = triage(data, now=NOW)
    _, pe = _views(data)
    result = adapter.apply_report(pe, report)
    entry = report.entry_va
    first, second = report.tls_callbacks
    assert pe.transactions == 1
    assert result.comments == [entry, first, second]
    assert result.functions == [first, second] and result.symbols == [first, second]
    assert pe.get_comment_at(entry).startswith(f"{COMMENT_PREFIX} entry point; anomaly score ")
    assert pe.get_comment_at(first) == f"{COMMENT_PREFIX} TLS callback 0 (1 of 2), runs before the entry point"
    assert pe.get_symbol_at(first).name == "tls_callback_0"
    # tags for the Tags sidebar at the entry point and every callback
    assert result.tags == [entry, first, second]
    assert pe.get_tag_type(adapter.TAG_TYPE).icon == adapter.TAG_ICON
    assert pe.get_tags_at(first)[0].data == "TLS callback 0 (1 of 2), runs before the entry point"
    assert pe.get_tags_at(entry)[0].data.startswith("entry point; anomaly score ")
    assert pe.get_function_at(first) is not None and not pe.get_function_at(first).auto
    assert pe.get_symbol_at(second).name == "tls_callback_1"
    assert pe.get_symbol_at(second).type == bn.SymbolType.FunctionSymbol


def test_entry_point_that_is_also_a_tls_callback_keeps_both_lines():
    data = _image(tls_callbacks=[0x1000])
    report = triage(data, now=NOW)
    _, pe = _views(data)
    result = adapter.apply_report(pe, report)
    assert report.tls_callbacks == (report.entry_va,)
    assert result.comments == [report.entry_va]
    lines = pe.get_comment_at(report.entry_va).splitlines()
    assert lines[0].startswith(f"{COMMENT_PREFIX} entry point")
    assert lines[1] == f"{COMMENT_PREFIX} TLS callback 0 (1 of 1), runs before the entry point"


def test_apply_report_keeps_user_work():
    data = _image()
    report = triage(data, now=NOW)
    _, pe = _views(data)
    first, second = report.tls_callbacks
    pe.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, first, "my_callback"))
    pe.create_user_function(second)
    pe.set_comment_at(report.entry_va, "analyst note")
    result = adapter.apply_report(pe, report)
    assert pe.get_symbol_at(first).name == "my_callback"
    assert result.functions == [first] and result.symbols == [second]
    assert pe.get_comment_at(report.entry_va).splitlines()[0] == "analyst note"
    # running twice replaces the PE Triage line instead of adding another one
    adapter.apply_report(pe, report)
    assert sum(line.startswith(COMMENT_PREFIX) for line in pe.get_comment_at(report.entry_va).splitlines()) == 1


def test_apply_report_options_and_non_pe_views():
    data = _image()
    report = triage(data, now=NOW)
    raw, pe = _views(data)
    result = adapter.apply_report(pe, report, adapter.AnnotateOptions(comments=False, define_tls_functions=False,
                                                                       tags=False))
    assert result == adapter.ApplyResult() and pe.comments == {} and pe.functions == [] and pe.tags == {}
    assert adapter.apply_report(raw, report) == adapter.ApplyResult()
    assert raw.comments == {}
    assert adapter.apply_report(pe, triage(b"junk")) == adapter.ApplyResult()
    no_entry = triage(_image(entry_rva=0, dll=True, tls_callbacks=None), now=NOW)
    assert adapter.apply_report(pe, no_entry).comments == []


def test_apply_report_skips_callbacks_outside_the_view():
    data = _image(tls_callbacks=[0x1000, 0x900000])
    report = triage(data, now=NOW)
    _, pe = _views(data)
    result = adapter.apply_report(pe, report)
    assert result.functions == [report.tls_callbacks[0]]


def test_a_failure_inside_the_undo_group_reverts_everything(monkeypatch):
    data = _image()
    report = triage(data, now=NOW)
    _, pe = _views(data)

    def broken(address, plat=None):
        raise RuntimeError("analysis failure")

    monkeypatch.setattr(pe, "create_user_function", broken)
    with pytest.raises(RuntimeError):
        adapter.apply_report(pe, report)
    assert pe.reverted == 1
    assert pe.comments == {}


def test_views_without_undo_support(monkeypatch):
    data = _image()
    report = triage(data, now=NOW)
    _, pe = _views(data)
    monkeypatch.setattr(pe, "undoable_transaction", None)
    assert adapter.apply_report(pe, report).comments


def test_run_triage_stores_the_state():
    data = _image()
    raw, pe = _views(data)
    phases = []
    report, applied = adapter.run_triage(pe, progress=phases.append, now=NOW)
    assert phases[0] == "reading the file" and phases[-1] == "annotating the view"
    assert report.file_name == "sample.exe"
    stored = pe.metadata[adapter.STATE_KEY]
    assert isinstance(stored, str) and json.loads(stored)["format"] == "pe-triage-state"
    state = adapter.load_state(pe)
    assert state.report == report
    assert list(state.comments) == sorted(applied.comments)
    assert list(state.functions) == sorted(applied.functions)
    # a second run replaces the comment lines of the previous run: lines at addresses it does not annotate are
    # removed (user text is kept) and only its own addresses are stored; TLS functions stay listed
    pe.comments[1] = f"{COMMENT_PREFIX} old line"
    pe.comments[2] = f"user text\n{COMMENT_PREFIX} old line"
    pe.metadata[adapter.STATE_KEY] = state_to_json(TriageState(report, (1, 2), (3,)))
    _, again = adapter.run_triage(pe, now=NOW)
    state = adapter.load_state(pe)
    assert 1 not in pe.comments and pe.comments[2] == "user text"
    assert again.removed_comments == [1, 2]
    assert set(state.comments) == set(again.comments) and not {1, 2} & set(state.comments)
    assert 3 in state.functions
    report, _ = adapter.run_triage(raw, now=NOW)
    assert report.ok and raw.comments == {}


def test_run_triage_with_default_time_and_limits():
    data = _image()
    _, pe = _views(data)
    report, _ = adapter.run_triage(pe)
    assert report.ok
    with pytest.raises(adapter.TriageInputError):
        adapter.run_triage(pe, max_bytes=10)


def test_loading_state_tolerates_bad_metadata():
    _, pe = _views(_image())
    assert adapter.load_state(pe) is None
    pe.metadata[adapter.STATE_KEY] = 42
    assert adapter.load_state(pe) is None
    pe.metadata[adapter.STATE_KEY] = "{not json"
    assert adapter.load_state(pe) is None
    pe.metadata_error = RuntimeError("database closed")
    assert adapter.load_state(pe) is None
    warnings = [entry[1] for entry in bn.LOG if entry[0] == "warn"]
    assert any("unexpected type" in text for text in warnings)
    assert any("ignoring the stored PE Triage report: invalid JSON" in text for text in warnings)
    assert any("database closed" in text for text in warnings)


def test_clear_annotations():
    data = _image()
    _, pe = _views(data)
    report, applied = adapter.run_triage(pe, now=NOW)
    pe.set_comment_at(report.entry_va, "analyst\n" + pe.get_comment_at(report.entry_va))
    transactions = pe.transactions
    assert pe.tags
    changed = adapter.clear_annotations(pe)
    assert changed == adapter.ClearResult(True, len(applied.comments), len(applied.tags))
    assert pe.transactions == transactions + 1
    assert pe.get_comment_at(report.entry_va) == "analyst"
    assert pe.get_comment_at(report.tls_callbacks[0]) == ""
    assert pe.tags == {}
    assert adapter.STATE_KEY not in pe.metadata
    assert pe.get_function_at(report.tls_callbacks[0]) is not None  # functions stay
    assert adapter.clear_annotations(pe) == adapter.ClearResult(False)


def test_show_report():
    data = _image()
    _, pe = _views(data)
    report = triage(data, "sample.exe", now=NOW)
    adapter.show_report(pe, report)
    title, markdown, plain = pe.reports[-1]
    assert title == "PE Triage: sample.exe"
    assert markdown.startswith("# PE Triage: sample\\.exe")
    assert plain.startswith("PE Triage: sample.exe")
