"""Report fields of schema 2, their rendering (with and without a view) and their JSON form."""

from __future__ import annotations

import json
import struct

import pytest

from noise import noise
from pe_builder import SCN_DATA, SCN_RWX, PEBuilder, SectionSpec, manifest_blob, version_info_blob, win_certificate
from pe_triage.core.annotate import COMMENT_PREFIX, entry_target_comment
from pe_triage.core.errors import ParseError
from pe_triage.core.render import ViewContext, render_markdown, render_text
from pe_triage.core.report import TriageReport, triage
from pe_triage.core.serialize import (
    TriageState,
    report_from_dict,
    report_from_json,
    report_to_dict,
    report_to_json,
    state_from_json,
    state_to_json,
)
from pe_triage.core.timefmt import format_date
from pe_triage.core.userdb import parse_user_database

NOW = 1_800_000_000
#: Synthetic stub code (mov eax, 'MYPK'; push eax; ret).
STUB = bytes.fromhex("b84d59504b50c3") + b"\x90" * 16


def _rich_report() -> TriageReport:
    jump = b"\xe9" + struct.pack("<i", 0x2000 - 0x1005)
    data = PEBuilder(
        dll=True, exports=["Run", ("Fwd", "KERNEL32.Sleep")], export_name="demo.dll",
        imports=[("KERNEL32.dll", ["ExitProcess"])], delay_imports=[("USER32.dll", ["MessageBoxW"])],
        sections=[SectionSpec(b".text", jump + b"\xcc" * 16), SectionSpec(b".stub", STUB, SCN_RWX)],
        resources=[(16, 1, 1033, version_info_blob([("CompanyName", "Example <b>Corp</b>"), ("Comments", "x")])),
                   (24, 1, 1033, manifest_blob()), (10, 7, 1033, PEBuilder().build().bytes()),
                   ("BLOB", 1, 0, noise(40, 8192))],
        certificate=win_certificate(64), tls_callbacks=[0x1004], rich=[(0x102, 30133, 1)],
    ).build().bytes()
    database = parse_user_database("[Stub]\nsignature = B8 4D\n", "mine.txt")
    return triage(data, "demo.dll", now=NOW, tool_version="9.9.9", user_signatures=database)


def test_schema_2_fields():
    report = _rich_report()
    assert report.tool_version == "9.9.9" and report.triaged_at == NOW
    assert report.user_signatures == "1 user signature(s) from mine.txt"
    assert report.entry_hops == ((0x2000, "jmp rel32"),) and report.entry_target == 0x2000
    assert report.delay_import_dlls == 1 and report.delay_import_functions == 1
    assert (report.export_name, report.export_count, report.export_forwarded) == ("demo.dll", 2, 1)
    assert ("CompanyName", "Example <b>Corp</b>") in report.version_info
    assert report.manifest_level == "requireAdministrator"
    assert report.resource_count == 4
    kinds = {item.type: item.kind for item in report.resources}
    assert kinds["RCDATA"] == "PE image" and kinds["BLOB"] == "high entropy" and kinds["MANIFEST"] == ""
    assert report.resources[0].size >= report.resources[-1].size  # largest first
    assert len(report.certificates) == 1 and report.certificates[0].certificate_type == 2
    assert "DLL" in report.file_flags and "DYNAMIC_BASE" in report.dll_flags
    assert report.clr_flag_names == []
    assert any(item.name == "Stub" for item in report.detections)


def test_dotnet_fields():
    report = triage(PEBuilder(clr=True, clr_flags=0x9).build().bytes(), now=NOW)
    assert report.dotnet and report.clr_runtime == "2.5" and report.clr_metadata_version == "v4.0.30319"
    assert report.clr_flag_names == ["ILONLY", "STRONGNAMESIGNED"] and report.clr_problem == ""
    fake = triage(PEBuilder(directories={14: (0x1000, 0x48)}).build().bytes(), now=NOW)
    assert not fake.dotnet and fake.clr_runtime == "" and "not backed by file data" in fake.clr_problem
    assert "invalid CLR header" in render_markdown(fake)


def test_rendering_of_the_new_sections():
    report = _rich_report()
    markdown = render_markdown(report)
    assert "Triaged 2027-01-15 08:00:00 UTC; PE Triage 9\\.9\\.9; entropy threshold 7.20; 1 user signature\\(s\\) from" \
           " mine\\.txt." in markdown
    assert "| Entry point | VA 0x10001000 (RVA 0x1000 in \\.text); jumps to VA 0x10002000 (RVA 0x2000 in \\.stub) " \
           "through 1 transfer(s): jmp rel32 |" in markdown
    assert "| Imports | 1 function(s) from 1 DLL(s); 1 delay-loaded from 1 DLL(s) |" in markdown
    assert "| Exports | demo\\.dll: 2 function(s), 1 forwarded |" in markdown
    assert "| Requested execution level | requireAdministrator |" in markdown
    assert "| Certificates | 76 bytes at" in markdown and "revision 0x0200, type 2" in markdown
    assert "## Version information" in markdown and "Example &lt;b&gt;Corp&lt;\\/b&gt;" in markdown
    assert "## Resources" in markdown and "| PE image |" in markdown
    assert "| Product id | Build | Count |" in markdown and "| 0x102 | 30133 | 1 |" in markdown
    assert "Confidence values are fixed signature weights" in markdown
    assert "Anomaly score: each check counts once" in markdown
    assert "binaryninja://" not in markdown  # no view, no links
    text = render_text(report)
    assert "Version information: CompanyName = Example <b>Corp</b>" in text
    assert "Resource RCDATA/7/1033:" in text and ", PE image" in text
    assert "product id 0x102 build 30133 x1" in text
    assert "(anomaly score: each check counts once" in text and "(Confidence values" in text


def test_rendering_for_a_rebased_view():
    report = _rich_report()
    view = ViewContext(0x7FF000000, names={0x7FF001004: "tls_callback_0"}, comments=(0x7FF001000,),
                       functions=(0x7FF001004,), symbols=(0x7FF001004,), tags=tuple(range(20)))
    markdown = render_markdown(report, view)
    assert "VA [0x7ff001000](binaryninja://?expr=0x7ff001000)" in markdown
    assert "- 0: VA [0x7ff001004](binaryninja://?expr=0x7ff001004) in \\.text, tls\\_callback\\_0" in markdown
    assert "## Annotations applied" in markdown
    assert "- Comments: [0x7ff001000](binaryninja://?expr=0x7ff001000)" in markdown
    assert "- Tags: " in markdown and markdown.count("binaryninja://?expr=0xf)") == 1 and ", ..." in markdown
    plain = render_markdown(report, ViewContext(0x7FF000000, links=False))
    assert "binaryninja://" not in plain and "VA 0x7ff001000" in plain
    assert "Comments: none" in plain
    text = render_text(report, view)
    assert "TLS callbacks: 0: VA 0x7ff001004 in .text, tls_callback_0" in text
    assert "Annotations applied: Functions created: 0x7ff001004" in text


def _far_header_pe(e_lfanew: int = 0x400) -> bytes:
    """A PE start whose PE header lies far behind the DOS header (e_lfanew up to 0x1000 is accepted)."""
    head = bytearray(e_lfanew + 0x40)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, e_lfanew)
    head[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    return bytes(head)


def test_a_resource_pe_with_a_far_header_is_found_by_the_report_and_the_anomalies():
    data = PEBuilder(resources=[(10, 5, 1033, _far_header_pe()), (10, 6, 1033, b"\x01" * 0x1F0 + _far_header_pe(0x1000)),
                                (10, 7, 1033, b"\x01" * 0x200 + _far_header_pe())]).build().bytes()
    report = triage(data, now=NOW)
    kinds = {item.name: item.kind for item in report.resources}
    assert kinds == {"5": "PE image", "6": "PE image", "7": ""}  # the image must start in the first 0x200 bytes
    flagged = [item.detail for item in report.anomalies if item.name == "embedded_pe_in_resource"]
    assert sorted(flagged) == ["resource RCDATA/5/1033 (1088 bytes) holds a PE image",
                               "resource RCDATA/6/1033 (4656 bytes) holds a PE image"]


def test_many_resources_are_summarised(monkeypatch):
    from pe_triage.core import report as report_module

    monkeypatch.setattr(report_module, "MAX_REPORTED_RESOURCES", 2)
    data = PEBuilder(resources=[(10, index, 1033, b"x" * (10 + index)) for index in range(4)]).build().bytes()
    report = triage(data, now=NOW)
    assert len(report.resources) == 2 and report.resource_count == 4
    assert "The 2 largest of 4 resources." in render_markdown(report)


def test_json_round_trip_of_every_new_field():
    report = _rich_report()
    text = report_to_json(report)
    assert report_from_json(text) == report
    document = json.loads(text)
    assert document["schema"] == 2 and document["entry_hops"] == [[0x2000, "jmp rel32"]]
    state = TriageState(report, (1,), (2,), (3,), (4, 4))
    loaded = state_from_json(state_to_json(state))
    assert loaded == TriageState(report, (1,), (2,), (3,), (4,))


def test_schema_1_documents_are_still_read():
    report = triage(PEBuilder(rich=[(0x104, 30148, 1)]).build().bytes(), "old.exe", now=NOW)
    document = report_to_dict(report)
    added = ["triaged_at", "tool_version", "entropy_threshold", "user_signatures", "file_entropy", "entry_hops",
             "delay_import_dlls", "delay_import_functions", "clr_flags", "clr_runtime", "clr_metadata_version",
             "clr_problem", "export_name", "export_count", "export_forwarded", "overlay_type", "version_info",
             "manifest_level", "resources", "resource_count", "certificates"]
    for key in added:
        del document[key]
    del document["rich"]["padding_valid"]
    document["schema"] = 1
    old = report_from_dict(document)
    assert old.file_name == "old.exe" and old.triaged_at == 0 and old.resources == () and old.rich.padding_valid
    assert old.schema == 2  # upgraded in memory
    state = json.loads(state_to_json(TriageState(report, (5,), (6,))))
    state["version"] = 1
    del state["symbols"], state["tags"]
    assert state_from_json(json.dumps(state)).tags == ()


@pytest.mark.parametrize(
    "key, value, message",
    [("entry_hops", [[1]], "must be \\[rva, kind\\]"), ("version_info", [["a"]], "must be \\[key, value\\]"),
     ("certificates", [[1, 2, 3]], "must be \\[offset, length, revision, type\\]"),
     ("resources", [{"type": "x"}], "missing 'name'"), ("entropy_threshold", 9, "between 0.0 and 8.0"),
     ("tool_version", "x" * 100, "'tool_version' must be a string")],
)
def test_validation_of_the_new_fields(key, value, message):
    document = report_to_dict(_rich_report())
    document[key] = value
    with pytest.raises(ParseError, match=message):
        report_from_dict(document)


def test_comment_helpers_and_dates():
    report = _rich_report()
    assert entry_target_comment(report) == f"{COMMENT_PREFIX} the entry point jumps here (jmp rel32)"
    assert format_date(1619827200) == "2021-05-01"
    assert format_date(10 ** 18) == "0xde0b6b3a7640000"


def test_status_line_overrides_the_database_summary():
    database = parse_user_database("[A]\nsignature = 01\n", "a.txt")
    report = triage(PEBuilder().build().bytes(), now=NOW, user_signatures=database, user_signature_status="custom")
    assert report.user_signatures == "custom"
    failed = triage(PEBuilder().build().bytes(), now=NOW, user_signature_status="file was not loaded")
    assert failed.user_signatures == "file was not loaded"
    error = triage(b"junk", now=NOW, tool_version="1")
    assert error.tool_version == "1" and error.triaged_at == NOW and not error.ok
    assert SCN_DATA  # the module's builder imports stay in use
