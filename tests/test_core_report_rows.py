"""The Overlay and Timestamp rows of the report and the report fields behind them."""

from __future__ import annotations

import dataclasses

import pytest

from pe_builder import PEBuilder, win_certificate
from pe_triage.core.anomalies import overlay_breakdown
from pe_triage.core.errors import ParseError
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.render import render_markdown, render_text
from pe_triage.core.report import triage
from pe_triage.core.serialize import report_from_dict, report_from_json, report_to_dict, report_to_json

NOW = 1_800_000_000


def _row(report, key: str) -> str:
    prefix = f"  {key}: "
    return next(line[len(prefix):] for line in render_text(report).splitlines() if line.startswith(prefix))


# -- overlay ------------------------------------------------------------------------------

def test_signed_files_show_the_certificate_table_not_appended_data():
    data = PEBuilder(certificate=win_certificate()).build().bytes()
    report = triage(data, "signed.dll", now=NOW)
    assert report.overlay_unexplained == 0 and report.overlay_explained == ("the certificate table",)
    assert _row(report, "Overlay") == (f"{report.overlay_size:,} bytes at {report.overlay_offset:#x} "
                                       "(the certificate table only; no appended data)")
    assert "overlay" not in {item.name for item in report.anomalies}  # the same accounting as the finding
    assert "(the certificate table only; no appended data)" in render_markdown(report)


def test_appended_data_besides_the_certificate_table_is_named():
    data = PEBuilder(certificate=win_certificate(), overlay=b"appended" * 20).build().bytes()
    report = triage(data, now=NOW)
    finding = next(item for item in report.anomalies if item.name == "overlay")
    assert finding.detail.startswith(f"{report.overlay_unexplained} byte(s) of data after the image")
    assert _row(report, "Overlay") == (f"{report.overlay_size:,} bytes at {report.overlay_offset:#x}: "
                                       f"{report.overlay_unexplained:,} bytes of appended data besides the certificate "
                                       "table")


def test_overlay_without_known_structures_and_with_a_type():
    data = PEBuilder(overlay=b"PK\x03\x04" + b"\x00" * 60).build().bytes()
    report = triage(data, now=NOW)
    assert report.overlay_explained == () and report.overlay_unexplained == 64
    assert _row(report, "Overlay") == f"64 bytes at {report.overlay_offset:#x} ({report.overlay_type})"
    assert report.overlay_type
    assert _row(triage(PEBuilder().build().bytes(), now=NOW), "Overlay") == "none"


def test_zero_padding_before_the_certificate_table_counts_as_padding():
    built = PEBuilder(certificate=win_certificate()).build()
    data = bytearray(built.bytes())
    start = parse_pe(bytes(data)).overlay_offset
    cert_offset = built.directory(4)
    # move the table 4 bytes later and fill the gap with zeros
    offset = int.from_bytes(data[cert_offset:cert_offset + 4], "little")
    table = bytes(data[offset:])
    data[offset:] = b"\x00" * 4 + table
    built.data[:] = data
    built.u32(cert_offset, offset + 4)
    padded = built.bytes()
    info = parse_pe(padded)
    assert info.overlay_offset == start
    breakdown = overlay_breakdown(info, padded)
    assert breakdown.explained == ("the certificate table", "alignment padding") and breakdown.unexplained == 0
    report = triage(padded, now=NOW)
    assert _row(report, "Overlay").endswith("(the certificate table and alignment padding only; no appended data)")
    # eight zero bytes are more than alignment padding
    eight = PEBuilder(certificate=win_certificate(), overlay=bytes(8)).build().bytes()
    breakdown = overlay_breakdown(parse_pe(eight), eight)
    assert breakdown.explained == ("the certificate table",) and breakdown.unexplained == 8
    assert "overlay" in {item.name for item in triage(eight, now=NOW).anomalies}


def test_overlay_breakdown_without_an_overlay():
    data = PEBuilder().build().bytes()
    assert overlay_breakdown(parse_pe(data), data).explained == ()
    assert overlay_breakdown(parse_pe(data), data).unexplained == 0


def test_reports_without_the_breakdown_show_the_plain_overlay():
    data = PEBuilder(certificate=win_certificate()).build().bytes()
    report = dataclasses.replace(triage(data, now=NOW), overlay_unexplained=None, overlay_explained=())
    assert _row(report, "Overlay") == f"{report.overlay_size:,} bytes at {report.overlay_offset:#x}"


# -- timestamp ------------------------------------------------------------------------------

def test_reproducible_builds_show_a_content_hash_not_a_date():
    report = triage(PEBuilder(repro=True, timestamp=0x920A031D).build().bytes(), now=NOW)
    assert report.reproducible_build
    assert _row(report, "Timestamp") == "0x920a031d (reproducible build: content hash, not a date)"
    assert "2047" not in render_markdown(report)
    normal = triage(PEBuilder(timestamp=0x65A0B2C0).build().bytes(), now=NOW)
    assert not normal.reproducible_build and _row(normal, "Timestamp") == "0x65a0b2c0 (2024-01-12 03:32:16 UTC)"


def test_reproducible_build_with_a_zero_timestamp():
    report = triage(PEBuilder(repro=True, timestamp=0).build().bytes(), now=NOW)
    assert report.reproducible_build and "reproducible" not in _row(report, "Timestamp")


# -- serialisation ------------------------------------------------------------------------------

def test_new_fields_round_trip_and_older_documents_still_read():
    data = PEBuilder(repro=True, timestamp=0x920A031D, certificate=win_certificate()).build().bytes()
    report = triage(data, now=NOW)
    assert report_from_json(report_to_json(report)) == report
    document = report_to_dict(report)
    for key in ("reproducible_build", "overlay_unexplained", "overlay_explained"):
        del document[key]
    older = report_from_dict(document)
    assert older.reproducible_build  # taken from the reproducible_build finding
    assert older.overlay_unexplained is None and older.overlay_explained == ()
    document["anomalies"] = []
    assert not report_from_dict(document).reproducible_build


@pytest.mark.parametrize("key, value, message", [
    ("reproducible_build", 1, "must be true or false"),
    ("overlay_unexplained", -1, "must be an integer"),
    ("overlay_explained", ["x"] * 17, "at most 16 items"),
    ("overlay_explained", [3], "must be a string"),
])
def test_new_fields_are_validated(key, value, message):
    document = report_to_dict(triage(PEBuilder().build().bytes(), now=NOW))
    document[key] = value
    with pytest.raises(ParseError, match=message):
        report_from_dict(document)
