from __future__ import annotations

import json

import pytest

from pe_builder import SCN_RWX, PEBuilder, SectionSpec
from pe_triage.core.errors import ParseError
from pe_triage.core.report import TriageReport, triage
from pe_triage.core.serialize import (
    MAX_JSON_LENGTH,
    REPORT_FORMAT,
    STATE_FORMAT,
    TriageState,
    report_from_dict,
    report_from_json,
    report_to_dict,
    report_to_json,
    state_from_json,
    state_to_json,
)

NOW = 1_800_000_000


def _report() -> TriageReport:
    data = PEBuilder(
        imports=[("KERNEL32.dll", ["LoadLibraryA", 5])], tls_callbacks=[0x1000, 0x1004], rich=[(0x104, 30148, 12)],
        pdb_path="café.pdb", overlay=b"\x00\x01", checksum=0x1234,
        sections=[SectionSpec(b"UPX0", b"", SCN_RWX, virtual_size=0x2000, raw_size=0), SectionSpec(b"UPX1", b"\x60\xbe" * 8)],
        entry=(1, 0),
    ).build().bytes()
    return triage(data, "sample é.exe", now=NOW)


def test_report_round_trip():
    report = _report()
    assert report.rich is not None and report.detections and report.anomalies and report.tls_callbacks
    text = report_to_json(report)
    assert text.isascii()
    assert report_from_json(text) == report
    assert report_from_json(text.encode()) == report
    assert report_from_json(bytearray(text.encode())) == report
    assert report_from_dict(json.loads(text)) == report
    assert report_to_json(report_from_json(text)) == text


def test_error_report_round_trip():
    report = triage(b"MZ" + b"\x00" * 10, "bad")
    assert report_from_json(report_to_json(report)) == report


def test_writing_is_deterministic_and_pretty_printing_is_equivalent():
    report = _report()
    assert report_to_json(report) == report_to_json(_report())
    pretty = report_to_json(report, indent=2)
    assert "\n  \"anomalies\": [" in pretty
    assert report_from_json(pretty) == report
    assert report_to_dict(report)["format"] == REPORT_FORMAT


def test_state_round_trip():
    report = _report()
    state = TriageState(report, comments=(5, 3, 5), functions=(0x401000,))
    text = state_to_json(state)
    loaded = state_from_json(text)
    assert loaded.report == report
    assert loaded.comments == (3, 5)
    assert loaded.functions == (0x401000,)
    assert json.loads(text)["format"] == STATE_FORMAT


def _mutated(**changes):
    document = report_to_dict(_report())
    for key, value in changes.items():
        if value is KeyError:
            del document[key]
        else:
            document[key] = value
    return json.dumps(document)


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"format": "other"}, "not a pe-triage-report"),
        ({"schema": 99}, "unsupported schema 99"),
        ({"schema": "1"}, "'schema' must be an integer"),
        ({"file_size": KeyError}, "missing 'file_size'"),
        ({"file_size": -1}, "'file_size' must be an integer"),
        ({"file_size": True}, "'file_size' must be an integer"),
        ({"machine": 0x10000}, "'machine' must be an integer"),
        ({"pe32_plus": 1}, "must be true or false"),
        ({"md5": "XYZ"}, "'md5' must be 32 lower-case hex digits"),
        ({"md5": "A" * 32}, "'md5' must be 32 lower-case hex digits"),
        ({"file_name": 5}, "'file_name' must be a string"),
        ({"file_name": "x" * 70000}, "'file_name' must be a string"),
        ({"linker_version": "1" * 17}, "'linker_version' must be a string"),
        ({"checksum_computed": "x"}, "'checksum_computed' must be an integer"),
        ({"tls_callbacks": {}}, "'tls_callbacks' must be a list"),
        ({"tls_callbacks": [1.5]}, "tls_callbacks\\[0\\] must be an integer"),
        ({"tls_callbacks": list(range(5000))}, "at most 4096 items"),
        ({"rich": []}, "report.rich must be an object"),
        ({"sections": [{"index": 0}]}, "missing 'name'"),
        ({"sections": ["x"]}, "must be an object"),
        ({"detections": [{"name": "x", "confidence": 2.0, "evidence": [], "category": "packer"}]}, "between 0.0 and 1.0"),
        ({"detections": [{"name": "x", "confidence": True, "evidence": [], "category": "packer"}]}, "must be a number"),
        ({"detections": [{"name": "x", "confidence": 0.5, "evidence": [], "category": "virus"}]}, "must be one of"),
        ({"detections": [{"name": "x", "confidence": 0.5, "evidence": [3], "category": "packer"}]}, "must be a string"),
        ({"anomalies": [{"name": "x", "severity": "critical", "detail": ""}]}, "must be one of"),
        ({"score": 101}, "'score' must be an integer between 0 and 100"),
        ({"warnings": "text"}, "must be a list"),
    ],
)
def test_report_validation(changes, message):
    with pytest.raises(ParseError, match=message):
        report_from_json(_mutated(**changes))


def test_rich_and_section_validation():
    document = report_to_dict(_report())
    document["rich"]["entries"] = [[1, 2]]
    with pytest.raises(ParseError, match="tool_id, version, count"):
        report_from_dict(document)
    document["rich"]["entries"] = [[1, 2, 1 << 40]]
    with pytest.raises(ParseError, match="must be an integer between 0 and 4294967295"):
        report_from_dict(document)
    document = report_to_dict(_report())
    document["sections"][0]["entropy"] = 9.5
    with pytest.raises(ParseError, match="'entropy' must be between 0.0 and 8.0"):
        report_from_dict(document)


def test_unknown_keys_are_ignored():
    document = report_to_dict(_report())
    document["added_in_a_later_version"] = {"x": 1}
    document["sections"][0]["extra"] = True
    assert report_from_dict(document) == _report()


@pytest.mark.parametrize(
    "text, message",
    [
        ("", "invalid JSON"),
        ("{", "invalid JSON"),
        ("[1, 2]", "must be an object"),
        ("NaN", "constant NaN is not allowed"),
        ('{"x": Infinity}', "constant Infinity is not allowed"),
        ("[" * 100000 + "]" * 100000, "invalid JSON"),
        # Python 3.11+ refuses integers this long; 3.10 parses them and the type check rejects them
        ("1" * 5000, "invalid JSON|must be an object"),
    ],
)
def test_json_level_problems(text, message):
    with pytest.raises(ParseError, match=message):
        report_from_json(text)


def test_size_and_encoding_limits():
    with pytest.raises(ParseError, match="larger than"):
        report_from_json(b" " * (MAX_JSON_LENGTH + 1))
    with pytest.raises(ParseError, match="longer than"):
        report_from_json(" " * (MAX_JSON_LENGTH + 1))
    with pytest.raises(ParseError, match="not UTF-8"):
        report_from_json(b"\xff\xfe")
    with pytest.raises(ParseError, match="must be text"):
        report_from_json(42)  # type: ignore[arg-type]


def test_state_validation():
    report = _report()
    good = json.loads(state_to_json(TriageState(report, (1,), ())))
    for key, value, message in (
        ("format", "x", "not a pe-triage-state"),
        ("version", 3, "unsupported version 3"),
        ("comments", [-1], "must be an integer"),
        ("functions", "x", "must be a list"),
        ("report", None, "report must be an object"),
    ):
        document = dict(good)
        document[key] = value
        with pytest.raises(ParseError, match=message):
            state_from_json(json.dumps(document))
    document = dict(good)
    del document["comments"]
    with pytest.raises(ParseError, match="missing 'comments'"):
        state_from_json(json.dumps(document))
