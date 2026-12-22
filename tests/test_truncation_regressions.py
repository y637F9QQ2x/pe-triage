"""Regression tests: capped counts and cut values are marked as such instead of looking complete."""

from __future__ import annotations

import json
import struct

import pytest

import binaryninja as bn
from pe_builder import PEBuilder, version_info_blob, win_certificate
from pe_triage import bn_adapter as adapter
from pe_triage.core import exports as exports_module
from pe_triage.core import pe_parser as parser_module
from pe_triage.core import resources as resources_module
from pe_triage.core import userdb as userdb_module
from pe_triage.core.anomalies import score_anomalies
from pe_triage.core.certificate import MAX_CERTIFICATES
from pe_triage.core.errors import ParseError
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.reader import ByteReader
from pe_triage.core.render import VERSION_TRUNCATED_NOTE, render_markdown, render_text
from pe_triage.core.report import triage
from pe_triage.core.resources import RT_RCDATA, RT_VERSION, parse_resources, parse_version_info
from pe_triage.core.serialize import report_from_dict, report_from_json, report_to_dict, report_to_json
from pe_triage.core.userdb import MAX_CONTENT, parse_user_database

NOW = 1_800_000_000


def _row(report, key: str) -> str:
    prefix = f"  {key}: "
    return next(line[len(prefix):] for line in render_text(report).splitlines() if line.startswith(prefix))


# -- A-A1: capped import, export and resource counts are lower bounds ----------------------------

def test_capped_import_counts_are_shown_as_at_least(monkeypatch):
    data = PEBuilder(imports=[("KERNEL32.dll", ["A", "B", "C"])],
                     delay_imports=[("USER32.dll", ["D", "E", "F"])]).build().bytes()
    complete = triage(data, now=NOW)
    assert not complete.imports_truncated and not complete.delay_imports_truncated
    assert _row(complete, "Imports") == "3 function(s) from 1 DLL(s); 3 delay-loaded from 1 DLL(s)"
    monkeypatch.setattr(parser_module, "MAX_IMPORTED_FUNCTIONS", 2)
    report = triage(data, now=NOW)
    assert report.import_functions == 2 and report.imports_truncated
    assert report.delay_import_functions == 2 and report.delay_imports_truncated
    assert _row(report, "Imports") == ("at least 2 function(s) from 1 DLL(s); at least 2 delay-loaded from 1 DLL(s)")
    assert "at least 2 function(s) from 1 DLL(s)" in render_markdown(report)


def test_the_import_descriptor_cap_marks_the_count(monkeypatch):
    data = PEBuilder(imports=[("A.dll", ["a"]), ("B.dll", ["b"])]).build().bytes()
    monkeypatch.setattr(parser_module, "MAX_IMPORT_DESCRIPTORS", 1)
    info = parse_pe(data)
    assert len(info.imports) == 1 and info.imports_truncated and not info.delay_imports_truncated


def test_capped_export_count_is_shown_as_at_least(monkeypatch):
    data = PEBuilder(dll=True, exports=["A", "B", "C"], export_name="demo.dll").build().bytes()
    assert not triage(data, now=NOW).exports_truncated
    assert _row(triage(data, now=NOW), "Exports") == "demo.dll: 3 function(s)"
    monkeypatch.setattr(exports_module, "MAX_EXPORTS", 2)
    report = triage(data, now=NOW)
    assert report.export_count == 2 and report.exports_truncated
    assert _row(report, "Exports") == "demo.dll: at least 2 function(s)"


def test_capped_resource_count_is_shown_as_at_least(monkeypatch):
    items = [(RT_RCDATA, index, 1033, bytes([index]) * 8) for index in range(1, 5)]
    data = PEBuilder(resources=items).build().bytes()
    assert not parse_pe(data).resources.truncated
    monkeypatch.setattr(resources_module, "MAX_RESOURCES", 3)
    monkeypatch.setattr("pe_triage.core.report.MAX_REPORTED_RESOURCES", 2)
    tree = parse_pe(data).resources
    assert tree.truncated and len(tree.entries) == 3
    report = triage(data, now=NOW)
    assert report.resources_truncated and report.resource_count == 3
    assert "The 2 largest of at least 3 resources." in render_markdown(report)


def test_the_truncation_flags_round_trip_and_older_documents_still_read(monkeypatch):
    monkeypatch.setattr(exports_module, "MAX_EXPORTS", 1)
    report = triage(PEBuilder(dll=True, exports=["A", "B"]).build().bytes(), now=NOW)
    assert report.exports_truncated
    assert report_from_json(report_to_json(report)) == report
    document = report_to_dict(report)
    keys = ("imports_truncated", "delay_imports_truncated", "exports_truncated", "resources_truncated",
            "version_info_truncated")
    assert all(document[key] is (key == "exports_truncated") for key in keys)
    for key in keys:
        del document[key]
    older = report_from_dict(document)
    assert not any(getattr(older, key) for key in keys)


@pytest.mark.parametrize("key", ["imports_truncated", "delay_imports_truncated", "exports_truncated",
                                 "resources_truncated", "version_info_truncated"])
def test_the_truncation_flags_are_validated(key):
    document = report_to_dict(triage(PEBuilder().build().bytes(), now=NOW))
    document[key] = 1
    with pytest.raises(ParseError, match="must be true or false"):
        report_from_dict(document)


# -- A-A2: cap notices survive the problem caps and the [:4] details ----------------------------

def _many_unbacked_leaves(count: int) -> bytes:
    """A resource tree root with ``count`` data entries whose data RVAs are not backed by the file."""
    header = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, count)
    entries = b"".join(struct.pack("<II", index + 1, 16 + 8 * count + 16 * index) for index in range(count))
    leaves = b"".join(struct.pack("<IIII", 0x7FFF0000 + index, 4, 0, 0) for index in range(count))
    return header + entries + leaves


def test_dropped_resource_problems_are_counted_and_the_cap_notice_is_kept(monkeypatch):
    blob = _many_unbacked_leaves(50)
    tree = parse_resources(ByteReader(blob), lambda rva: rva if rva < len(blob) else None, 0, len(blob))
    assert len(tree.problems) == resources_module.MAX_RESOURCE_PROBLEMS + 1
    assert tree.problems[-1] == f"{50 - resources_module.MAX_RESOURCE_PROBLEMS} further resource problem(s) suppressed"
    assert not tree.truncated
    monkeypatch.setattr(resources_module, "MAX_RESOURCES", 40)
    tree = parse_resources(ByteReader(blob), lambda rva: rva if rva < len(blob) else None, 0, len(blob))
    assert tree.truncated and len(tree.entries) == 40
    assert tree.problems[0].startswith("more than 40 resources") and tree.problems[0].endswith("the rest are ignored")


def test_the_resource_finding_keeps_the_cap_notice_and_counts_the_rest(monkeypatch):
    built = PEBuilder(resources=[(RT_RCDATA, index, 1033, b"x" * 8) for index in range(1, 9)]).build()
    data = bytearray(built.bytes())
    raw = built.raw_of["rsrc"]
    info = parse_pe(bytes(data))
    for entry in info.resources.entries:  # every data entry points outside the file
        leaf = next(position for position in range(raw, raw + 0x400, 4)
                    if struct.unpack_from("<I", data, position)[0] == entry.data_rva)
        struct.pack_into("<I", data, leaf, 0x7FF00000 + entry.name)
    monkeypatch.setattr(resources_module, "MAX_RESOURCES", 7)
    found = {item.name: item for item in score_anomalies(parse_pe(bytes(data)), bytes(data), NOW)}
    detail = found["resource_tree_malformed"].detail
    assert detail.startswith("more than 7 resources")
    assert detail.endswith(" (4 more)")  # 7 unbacked data entries and the notice: four shown


def test_the_certificate_finding_keeps_the_cap_notice_and_counts_the_rest():
    table = b"".join(win_certificate(8, revision=0x0300, kind=9) for _ in range(MAX_CERTIFICATES + 1))
    data = PEBuilder(certificate=table).build().bytes()
    detail = next(item.detail for item in score_anomalies(parse_pe(data), data, NOW)
                  if item.name == "certificate_malformed" and "no PKCS#7" not in item.detail)
    assert detail.startswith(f"more than {MAX_CERTIFICATES} certificate entries; the rest are ignored")
    assert detail.endswith(f" ({2 * MAX_CERTIFICATES + 1 - 4} more)")


# -- A-A3, A-A4: user signature files -----------------------------------------------------------

def test_every_json_signature_over_the_cap_is_counted(monkeypatch):
    monkeypatch.setattr(userdb_module, "MAX_USER_SIGNATURES", 3)
    document = {"signatures": [{"name": f"S{index}", "section": ".s"} for index in range(10)]}
    database = parse_user_database(json.dumps(document))
    assert len(database.signatures) == 3 and database.skipped == 7
    assert database.first_problem == "more than 3 signatures"
    peid = parse_user_database("".join(f"[S{index}]\nsignature = 01\n" for index in range(10)))
    assert (len(peid.signatures), peid.skipped) == (3, 7)  # both formats agree
    # invalid entries before the cap no longer hide valid ones behind it
    document["signatures"][:2] = [{"name": ""}, 5]
    database = parse_user_database(json.dumps(document))
    assert [item.name for item in database.signatures] == ["S2", "S3", "S4"] and database.skipped == 7
    exact = parse_user_database(json.dumps({"signatures": document["signatures"][2:5]}))
    assert len(exact.signatures) == 3 and exact.skipped == 0


def test_overlong_json_content_is_skipped_not_cut():
    fits = "x" * MAX_CONTENT
    longer = "\u00e9" * (MAX_CONTENT // 2) + "y"  # 257 bytes of UTF-8; a cut would split no character here
    database = parse_user_database(json.dumps({"signatures": [{"name": "fits", "content": fits},
                                                              {"name": "long", "content": longer}]}))
    assert [item.content for item in database.signatures] == [fits.encode()]
    assert database.skipped == 1
    assert database.first_problem == f"'long': content is {MAX_CONTENT + 1} bytes of UTF-8, more than {MAX_CONTENT}"


# -- A-A5: version information ------------------------------------------------------------------

def test_complete_version_information_is_not_marked():
    info = parse_version_info(version_info_blob([("CompanyName", "Example"), ("ProductName", "Demo")]))
    assert not info.truncated and info.dropped_strings == 0


def test_dropped_version_strings_are_counted_and_shown(monkeypatch):
    blob = version_info_blob([("CompanyName", "Example"), ("ProductName", "Demo"), ("Comments", "Third")])
    monkeypatch.setattr(resources_module, "MAX_VERSION_STRINGS", 2)
    info = parse_version_info(blob)
    assert len(info.strings) == 2 and info.dropped_strings == 1 and info.truncated
    report = triage(PEBuilder(resources=[(RT_VERSION, 1, 1033, blob)]).build().bytes(), now=NOW)
    assert report.version_info_truncated and len(report.version_info) == 2
    assert VERSION_TRUNCATED_NOTE in render_markdown(report)
    assert f"Version information: {VERSION_TRUNCATED_NOTE}" in render_text(report)
    assert report_from_json(report_to_json(report)).version_info_truncated


def test_cut_version_values_and_the_block_cap_are_marked(monkeypatch):
    blob = version_info_blob([("CompanyName", "Example Corporation")])
    monkeypatch.setattr(resources_module, "MAX_VERSION_VALUE", 4)
    info = parse_version_info(blob)
    assert info.strings == (("Comp", "Exam"),) and info.truncated and info.dropped_strings == 0
    monkeypatch.setattr(resources_module, "MAX_VERSION_VALUE", 1024)
    monkeypatch.setattr(resources_module, "MAX_VERSION_BLOCKS", 2)
    info = parse_version_info(blob)
    assert info.strings == () and info.truncated


def test_a_version_resource_larger_than_the_parsed_part_is_marked():
    blob = version_info_blob([("CompanyName", "Example")])
    report = triage(PEBuilder(resources=[(RT_VERSION, 1, 1033, blob + bytes(0x10000))]).build().bytes(), now=NOW)
    assert report.version_info and report.version_info_truncated
    assert not triage(PEBuilder(resources=[(RT_VERSION, 1, 1033, blob)]).build().bytes(), now=NOW) \
        .version_info_truncated


# -- A-A7: export and forwarder names cut at MAX_EXPORT_NAME ------------------------------------

def test_cut_export_and_forwarder_names_are_reported(monkeypatch):
    data = PEBuilder(dll=True, exports=["LongExportName", ("Fwd", "NTDLL.RtlAllocateHeap")],
                     export_name="d.dll").build().bytes()
    assert parse_pe(data).exports.problems == ()
    monkeypatch.setattr(exports_module, "MAX_EXPORT_NAME", 6)
    exports = parse_pe(data).exports
    assert {item.name for item in exports.functions} == {"LongEx", "Fwd"}  # "Fwd" fits
    assert "1 export name(s) are not terminated within 6 bytes and are cut short" in exports.problems
    assert "1 forwarder string(s) are not terminated within 6 bytes and are cut short" in exports.problems


# -- B-B1: views without a platform ------------------------------------------------------------

def _pe_view(data: bytes):
    info = parse_pe(data)
    raw = bn.BinaryView(data, view_type="Raw", filename="sample.exe")
    return bn.BinaryView(bytes(info.optional_header.size_of_image), start=info.image_base, view_type="PE",
                         parent_view=raw, image_base=info.image_base)


def test_the_fake_raises_like_the_real_api_without_a_platform():
    view = _pe_view(PEBuilder().build().bytes())
    view.platform = None
    with pytest.raises(Exception, match="no specified platform"):
        view.create_user_function(view.start)


def test_tls_callbacks_of_a_view_without_a_platform_keep_the_other_annotations():
    data = PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])], tls_callbacks=[0x1004, 0x1010]).build().bytes()
    report = triage(data, now=NOW)
    view = _pe_view(data)
    view.platform = None
    result = adapter.apply_report(view, report)
    assert view.reverted == 0 and result.functions == [] and view.functions == []
    assert result.symbols == list(report.tls_callbacks) and result.comments and result.tags
    assert any(level == "warn" and "no platform" in text for level, text, _ in bn.LOG)
    applied = adapter.run_triage(view)[1]
    assert applied.comments and applied.functions == [] and view.reverted == 0
    assert adapter.STATE_KEY in view.metadata


# -- B-B3: projects ----------------------------------------------------------------------------

def test_inside_a_project_the_project_file_name_is_used():
    view = _pe_view(PEBuilder().build().bytes())
    view.file.original_filename = "/projects/p/1f0e5b2c-staged"
    assert adapter.file_name(view) == "1f0e5b2c-staged"

    class ProjectFile:
        name = "evil.exe"

    view.file.project_file = ProjectFile()
    assert adapter.file_name(view) == "evil.exe"
    assert adapter.run_triage(view)[0].file_name == "evil.exe"


# -- B-B2: clearing while a triage run of the binary is in progress -----------------------------

def test_clear_is_refused_while_a_run_of_the_binary_is_in_progress(plugin_env, monkeypatch):
    view = _pe_view(PEBuilder(tls_callbacks=[0x1004]).build().bytes())
    plugin_env.cmd_triage(view)
    assert adapter.STATE_KEY in view.metadata
    key = plugin_env._view_key(view)
    monkeypatch.setattr(plugin_env, "_IN_FLIGHT", {key})
    bn.UI_ENABLED = True
    assert plugin_env.cmd_clear(view) is None
    assert bn.MESSAGES[-1][1] == "PE Triage is already running for this binary."
    assert adapter.STATE_KEY in view.metadata and view.comments
    plugin_env._IN_FLIGHT.clear()
    assert plugin_env.cmd_clear(view) is not None
    assert plugin_env._IN_FLIGHT == set()  # released after the clear
    assert adapter.STATE_KEY not in view.metadata


def test_clear_releases_the_claim_on_every_path(plugin_env, monkeypatch):
    view = _pe_view(PEBuilder().build().bytes())
    monkeypatch.setattr(plugin_env, "_IN_FLIGHT", set())
    assert plugin_env.cmd_clear(view) is None  # nothing stored
    assert plugin_env._IN_FLIGHT == set()
    plugin_env.cmd_triage(view)
    bn.UI_ENABLED = True
    bn.queue_response("message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin_env.cmd_clear(view) is None  # declined
    assert plugin_env._IN_FLIGHT == set()

    def broken(bv):
        raise RuntimeError("clear failed")

    monkeypatch.setattr(adapter, "clear_annotations", broken)
    with pytest.raises(RuntimeError):
        plugin_env.cmd_clear(view)
    assert plugin_env._IN_FLIGHT == set()


# -- D-D2: the signatureFile setting names both commands -----------------------------------------

def test_the_signature_file_setting_names_both_commands(plugin_env):
    description = dict(plugin_env.SETTINGS)["pe_triage.signatureFile"]["description"]
    assert description.endswith("when you run Triage file or Triage folder...")
