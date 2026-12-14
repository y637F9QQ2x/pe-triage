"""Regression tests for adversarial stored state, manifests, signature files and file names."""

from __future__ import annotations

import hashlib
import json
import os

import pytest

import binaryninja as bn
from pe_builder import SCN_RWX, PEBuilder, SectionSpec, manifest_blob
from pe_triage import bn_adapter as adapter
from pe_triage.core.checksum import compute_pe_checksum
from pe_triage.core.errors import ParseError
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.report import MAX_STATUS, _hashes, triage
from pe_triage.core.serialize import MAX_STRING, TriageState, state_from_json, state_to_json
from pe_triage.core.signatures import MAX_EVIDENCE, _Collector, detect_packer_compiler
from pe_triage.core.userdb import MAX_PROBLEM, parse_user_database

NOW = 1_800_000_000


def _rich_report():
    data = PEBuilder(
        imports=[("KERNEL32.dll", ["LoadLibraryA"])],
        sections=[SectionSpec(b"UPX0", b"", SCN_RWX, virtual_size=0x2000, raw_size=0),
                  SectionSpec(b"UPX1", b"\x60\xbe" * 8)],
        resources=[(24, 1, 1033, manifest_blob()), (10, 2, 1033, bytes(range(256)) * 4)],
        entry=(1, 0),
    ).build().bytes()
    return triage(data, "sample.exe", now=NOW)


def _float_paths(node, path=()):
    if isinstance(node, float):
        yield path
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _float_paths(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _float_paths(value, path + (index,))


def _set(document, path, value):
    for key in path[:-1]:
        document = document[key]
    document[path[-1]] = value


def test_huge_integer_in_any_float_field_is_a_parse_error():
    report = _rich_report()
    assert report.detections and report.resources
    text = state_to_json(TriageState(report))
    paths = list(_float_paths(json.loads(text)))
    names = {path[-1] if isinstance(path[-1], str) else path[-2] for path in paths}
    assert {"entropy", "file_entropy", "entropy_threshold", "confidence"} <= names
    for path in paths:
        document = json.loads(text)
        _set(document, path, 10 ** 400)
        with pytest.raises(ParseError):
            state_from_json(json.dumps(document))


def test_stored_state_with_a_huge_integer_does_not_wedge_the_adapter():
    report = _rich_report()
    document = json.loads(state_to_json(TriageState(report)))
    document["report"]["file_entropy"] = 10 ** 400
    view = bn.BinaryView(b"MZ")
    view.store_metadata(adapter.STATE_KEY, json.dumps(document))
    state, problem = adapter.load_state_detail(view)
    assert state is None and problem and "file_entropy" in problem
    assert adapter.load_state(view) is None


def test_overlong_manifest_level_still_round_trips():
    data = PEBuilder(resources=[(24, 1, 1033, manifest_blob(level="A" * 70))]).build().bytes()
    report = triage(data, "level.exe", now=NOW)
    assert report.manifest_level == "A" * 64
    assert state_from_json(state_to_json(TriageState(report))).report == report


def test_lone_surrogates_in_a_json_signature_are_skipped(tmp_path):
    for field in ("content", "section"):
        text = '{"signatures": [{"name": "X", "%s": "\\ud800abc"}, {"name": "Y", "content": "ok"}]}' % field
        database = parse_user_database(text.encode("utf-8"), "s.json")
        assert [item.name for item in database.signatures] == ["Y"]
        assert database.skipped == 1 and "surrogate" in database.first_problem
    path = tmp_path / "s.json"
    path.write_bytes(b'{"signatures": [{"name": "X", "content": "\\ud800abc"}]}')
    database, status = adapter.load_user_signatures(str(path))
    assert database is not None and database.skipped == 1 and "0 user signature(s)" in status


def test_long_problem_text_keeps_the_report_readable():
    text = "[A]\nsignature = " + "AB" * 40000 + "\n[B]\nsignature = 4D 5A\n"
    database = parse_user_database(text, "big.txt")
    assert database.skipped == 1 and len(database.first_problem) <= MAX_PROBLEM
    assert len(database.summary) < 1000
    data = PEBuilder().build().bytes()
    report = triage(data, "a.exe", now=NOW, user_signatures=database)
    assert state_from_json(state_to_json(TriageState(report))).report == report
    report = triage(data, "a.exe", now=NOW, user_signature_status="x" * (MAX_STRING + 5000))
    assert len(report.user_signatures) == MAX_STATUS <= MAX_STRING
    assert state_from_json(state_to_json(TriageState(report))).report == report


def test_evidence_per_detection_is_capped():
    found = _Collector()
    for index in range(MAX_EVIDENCE + 50):
        found.add("Tool", "tool", 0.5, f"evidence {index}")
    (detection,) = found.result()
    assert len(detection.evidence) == MAX_EVIDENCE


def test_user_signature_loop_polls_for_cancellation():
    data = PEBuilder(sections=[SectionSpec(b".text", b"\x00" * 0x4000)]).build().bytes()
    pe = parse_pe(data)
    text = "".join(f"[S{index}]\nsignature = 00 ?? ?? FF\nep_only = false\n" for index in range(640))
    database = parse_user_database(text, "many.txt")
    assert len(database.signatures) == 640

    def count(db):
        calls = []
        detect_packer_compiler(pe, data, user_signatures=db, poll=lambda: calls.append(1))
        return len(calls)

    assert count(database) - count(None) >= 9

    class Cancel(Exception):
        pass

    def cancel():
        raise Cancel()

    with pytest.raises(Cancel):
        detect_packer_compiler(pe, data, user_signatures=database, poll=cancel)


def test_checksum_and_hashes_poll_on_large_files():
    data = PEBuilder().build().bytes() + bytes(40 * 1024 * 1024)
    offset = parse_pe(data).e_lfanew + 4 + 20 + 64
    calls = []
    assert compute_pe_checksum(data, offset, poll=lambda: calls.append(1)) == compute_pe_checksum(data, offset)
    assert len(calls) >= 2
    calls.clear()
    view = memoryview(data)
    expected = (hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(), hashlib.sha256(data).hexdigest())
    assert _hashes(view, lambda: calls.append(1)) == expected == _hashes(view)
    assert len(calls) >= 2


def test_signature_cache_lookup_survives_a_concurrent_clear(tmp_path, monkeypatch):
    path = tmp_path / "userdb.txt"
    path.write_text("[A]\nsignature = 4D 5A\n", encoding="utf-8")

    class Racy(dict):
        def __contains__(self, key):
            self.clear()  # another thread clears the cache right after the membership test
            return True

    monkeypatch.setattr(adapter, "_SIGNATURE_CACHE", Racy())
    database, status = adapter.load_user_signatures(str(path))
    assert database is not None and len(database.signatures) == 1 and "1 user signature(s)" in status


def test_folder_triage_survives_undecodable_file_names(plugin_env, tmp_path, monkeypatch):
    monkeypatch.setattr(plugin_env._BatchHistory, "latest", None)  # restored afterwards: no leak into later tests
    sample = PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])]).build().bytes()
    names = ["a.exe", "b\udcff.exe", "c\ud800.exe"]
    monkeypatch.setattr(plugin_env.BatchTask, "_files", lambda self: [os.path.join(self.folder, n) for n in names])
    monkeypatch.setattr(plugin_env.BatchTask, "_read", lambda self, path, relative: sample)

    def strict(self, value):  # real Binary Ninja passes the text through cstr() = str.encode("utf-8")
        str(value).encode("utf-8")
        self._progress = str(value)
        self.progress_history.append(self._progress)

    monkeypatch.setattr(bn.BackgroundTask, "progress", property(lambda self: self._progress, strict))
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    assert task.failure == "" and len(task.rows) == 3, task.failure
    for relative, report in task.rows:
        relative.encode("utf-8")
        report.file_name.encode("utf-8")
    markdown, text = task.render()
    markdown.encode("utf-8")
    text.encode("utf-8")
