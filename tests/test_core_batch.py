"""The folder triage summary and its Markdown, text, CSV and JSON forms."""

from __future__ import annotations

import csv
import io
import json

import pytest

from pe_builder import PEBuilder, SectionSpec
from pe_triage.core.batch import (
    BATCH_FORMAT,
    CSV_COLUMNS,
    BatchResult,
    batch_to_csv,
    batch_to_dict,
    batch_to_json,
    batch_to_markdown,
    batch_to_text,
    export_kind,
    render_batch,
)
from pe_triage.core.render import md_escape
from pe_triage.core.report import triage

NOW = 1_800_000_000


def _result(**options) -> BatchResult:
    packed = triage(PEBuilder(sections=[SectionSpec(b"UPX0", b"\xc3")]).build().bytes(), "b.exe", now=NOW)
    plain = triage(PEBuilder().build().bytes(), "a.exe", now=NOW)
    broken = triage(b"MZ" + b"\x00" * 10, "=cmd.exe", now=NOW)
    values = dict(folder="C:/samples", rows=(("a.exe", plain), ("sub/b.exe", packed), ("=cmd.exe", broken)),
                  skipped=(("big.exe", "larger than the size limit"),), triaged_at=NOW, tool_version="1.1.2")
    values.update(options)
    return BatchResult(**values)


def test_rows_are_ranked_by_score_then_path():
    result = _result()
    scores = [report.score for _, report in result.ranked]
    assert scores == sorted(scores, reverse=True)
    same = BatchResult("x", rows=(("b", result.rows[0][1]), ("A", result.rows[0][1])))
    assert [path for path, _ in same.ranked] == ["A", "b"]


def test_markdown_and_text():
    result = _result(signature_status="user signature file 'x' was not loaded: missing")
    markdown = batch_to_markdown(result)
    assert markdown.startswith("# PE Triage of C\\:\\/samples\n")  # names from the file system are escaped
    assert "3 PE file(s), sorted by anomaly score; 1 file(s) skipped." in markdown
    assert "User signatures: " + md_escape("user signature file 'x' was not loaded: missing") + "\n" in markdown
    assert "| - | big\\.exe | skipped: larger than the size limit |  |  |" in markdown
    assert "\\=cmd\\.exe" in markdown
    text = batch_to_text(result)
    assert text.splitlines()[1] == "  3 PE file(s), sorted by anomaly score; 1 file(s) skipped."
    assert "  User signatures: user signature file 'x' was not loaded: missing" in text
    assert "    - big.exe: skipped (larger than the size limit)" in text
    assert render_batch(result, "markdown") == markdown


def test_status_of_cancelled_and_stopped_runs():
    assert "The run was cancelled" in _result(cancelled=True).status()
    stopped = _result(failure="MemoryError: <x>")
    assert "stopped early (MemoryError: <x>)" in stopped.status()
    assert "stopped early (MemoryError\\: &lt;x&gt;)" in batch_to_markdown(stopped)


def test_csv_lists_every_file_and_defuses_formulas():
    text = batch_to_csv(_result())
    assert render_batch(_result(), "csv") == text and "\r" not in text
    rows = list(csv.reader(io.StringIO(text)))
    assert tuple(rows[0]) == CSV_COLUMNS
    by_file = {row[1]: row for row in rows[1:]}
    assert by_file["sub/b.exe"][2] == "ok" and "UPX (packer, " in by_file["sub/b.exe"][3]
    assert "'=cmd.exe" in by_file and by_file["'=cmd.exe"][2].startswith("not a PE image:")
    assert by_file["big.exe"][0] == "" and by_file["big.exe"][2] == "skipped: larger than the size limit"
    assert len(by_file["a.exe"]) == len(CSV_COLUMNS) and len(by_file["a.exe"][8]) == 64
    for row in rows[1:]:
        assert not row[1].startswith(("=", "+", "-", "@"))


@pytest.mark.parametrize("value", ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"])
def test_every_formula_prefix_is_defused(value):
    result = BatchResult("f", skipped=((value, "x"),))
    rows = list(csv.reader(io.StringIO(batch_to_csv(result))))
    assert rows[1][1] == "'" + value


@pytest.mark.parametrize("value", ["a\rb", "\rx", "a\nb", "a\r\nb", "x\r"])
def test_line_breaks_in_names_are_quoted_on_every_python(value):
    # Python 3.10's csv writer left a bare "\r" unquoted with lineterminator="\n"; the row must be quoted.
    result = BatchResult("f", skipped=((value, "x"),))
    text = batch_to_csv(result)
    assert text.count("\n") - value.count("\n") == 2  # header + one row, each "\n"-terminated
    assert ('"' + _defused(value) + '"') in text
    for stream in (io.StringIO(text), io.StringIO(text, newline="")):
        rows = list(csv.reader(stream))
        assert len(rows) == 2 and rows[1][1] == _defused(value) and rows[1][2] == "skipped: x"
    plain = batch_to_csv(BatchResult("f", skipped=(("plain.exe", "x"),)))
    assert plain.splitlines()[1] == ",plain.exe,skipped: x,,,,,,,"


def _defused(value: str) -> str:
    return "'" + value if value.startswith("\r") else value


def test_json_document():
    result = _result(cancelled=True)
    document = json.loads(batch_to_json(result))
    assert document == batch_to_dict(result)
    assert document["format"] == BATCH_FORMAT and document["schema"] == 1
    assert document["folder"] == "C:/samples" and document["cancelled"] and document["triaged_at"] == NOW
    assert [item["path"] for item in document["files"]] == [path for path, _ in result.ranked]
    packed = next(item for item in document["files"] if item["path"] == "sub/b.exe")
    assert packed["detections"][0]["name"] == "UPX" and packed["error"] == ""
    assert document["skipped"] == [{"path": "big.exe", "reason": "larger than the size limit"}]
    assert batch_to_json(result).isascii() and render_batch(result, "json") == batch_to_json(result)


@pytest.mark.parametrize("path, kind", [
    ("a.csv", "csv"), ("A.JSON", "json"), ("x.md", "markdown"), ("x.markdown", "markdown"), ("x.txt", "csv"),
    ("noext", "csv"),
])
def test_export_kind(path, kind):
    assert export_kind(path) == kind


def test_empty_run():
    result = BatchResult("empty")
    assert "0 PE file(s)" in batch_to_markdown(result)
    assert list(csv.reader(io.StringIO(batch_to_csv(result)))) == [list(CSV_COLUMNS)]
    assert json.loads(batch_to_json(result))["files"] == []
