"""Regression tests for the reviewed improvements: false-positive fixes, parser limits, notes and new detections."""

from __future__ import annotations

import dataclasses
import json
import random
import struct

import pytest

import binaryninja as bn
from media_samples import png as media_png
from media_samples import samples as media_samples
from noise import noise as make_noise
from pe_builder import SCN_DATA, SCN_RWX, PEBuilder, SectionSpec, version_info_blob
from pe_triage import bn_adapter as adapter
from pe_triage.core import exports as exports_module
from pe_triage.core import pe_parser as parser_module
from pe_triage.core import render as render_module
from pe_triage.core import resources as resources_module
from pe_triage.core import signatures as signatures_module
from pe_triage.core.anomalies import score_anomalies
from pe_triage.core.batch import BatchResult, batch_to_csv, batch_to_dict, batch_to_markdown
from pe_triage.core.errors import ParseError
from pe_triage.core.overlay import (
    MEDIA_MAGICS,
    PYINSTALLER_MAGIC,
    decode_pyinstaller_cookie,
    find_pyinstaller_cookie,
    media_format,
)
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.render import imphash_note, limit_notes, render_markdown, render_text
from pe_triage.core.report import triage
from pe_triage.core.serialize import report_from_dict, report_from_json, report_to_dict, report_to_json
from pe_triage.core.signatures import detect_packer_compiler
from pe_triage.core.userdb import parse_user_database

NOW = 1_800_000_000
IMPORTS = [("KERNEL32.dll", ["ExitProcess", "GetModuleHandleW", "CreateFileW", "ReadFile", "WriteFile",
                             "CloseHandle", "GetLastError", "HeapAlloc", "HeapFree", "GetProcessHeap"])]
RICH_2019 = [(0x102, 30133, 1), (0x105, 30133, 20)]
DISCARDABLE = 0x02000000


def _clean(**options) -> PEBuilder:
    defaults = dict(imports=IMPORTS, checksum="auto", relocations=True)
    defaults.update(options)
    return PEBuilder(**defaults)


def _score(data: bytes):
    return score_anomalies(parse_pe(data), data, now=NOW)


def _found(items, name):
    return [item for item in items if item.name == name]


def _detect(data: bytes, **options):
    return detect_packer_compiler(parse_pe(data), data, **options)


def _detection(data: bytes, name: str, **options):
    return next((item for item in _detect(data, **options) if item.name == name), None)


def _with_data(needle: bytes) -> bytes:
    return PEBuilder(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b".rdata", needle, SCN_DATA)]).build().bytes()


# -- node-sea-fp, squirrel-aware-fp --------------------------------------------------------------

def test_the_bare_sea_blob_name_is_only_a_hint():
    found = _detection(_with_data(b"NODE_SEA_BLOB\x00NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:0"),
                       "Node.js single executable")
    assert found is not None and found.confidence == 0.2  # every Node.js build has both strings
    flipped = _detection(_with_data(b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1"), "Node.js single executable")
    assert flipped.confidence == 0.9 and "fuse flipped" in flipped.evidence[0]


def test_a_sea_blob_resource_is_strong_evidence():
    data = PEBuilder(resources=[(10, "NODE_SEA_BLOB", 1033, b"blob")]).build().bytes()
    found = _detection(data, "Node.js single executable")
    assert found.confidence == 0.9 and found.evidence[0].startswith("resource named NODE_SEA_BLOB")


def test_squirrel_aware_version_is_a_hint_with_an_honest_evidence():
    data = PEBuilder(resources=[(16, 1, 1033, version_info_blob([("SquirrelAwareVersion", "1")]))]).build().bytes()
    found = _detection(data, "Squirrel installer")
    assert found.confidence == 0.3 and found.category == "installer"
    assert found.evidence[0].startswith("version information SquirrelAwareVersion = ")
    assert "Squirrel-aware application" in found.evidence[0]


# -- driver-init-rwx ---------------------------------------------------------------------------------

def _driver(name: bytes = b"INIT", flags: int = SCN_RWX | DISCARDABLE, subsystem: int = 1) -> PEBuilder:
    return _clean(subsystem=subsystem, sections=[SectionSpec(b".text", b"\xc3" * 16),
                                                 SectionSpec(name, b"\xc3" * 16, flags)])


def test_a_drivers_discardable_init_section_is_low():
    found = _found(_score(_driver().build().bytes()), "wx_section")
    assert [item.severity for item in found] == ["low"] and "discardable INIT section of a driver" in found[0].detail
    for builder in (_driver(flags=SCN_RWX), _driver(name=b"INITX"), _driver(subsystem=3)):
        found = _found(_score(builder.build().bytes()), "wx_section")
        assert [item.severity for item in found] == ["high"] and "INIT section" not in found[0].detail


def test_imports_in_a_drivers_init_section_are_low():
    built = _driver().build()
    init_rva = built.section_rvas[1]
    built.u32(built.directory(12), init_rva).u32(built.directory(12) + 4, 16)  # the IAT in INIT
    found = _found(_score(built.bytes()), "imports_in_packer_section")
    assert [item.severity for item in found] == ["low"] and "discardable INIT section" in found[0].detail
    built = _driver(flags=SCN_RWX).build()
    built.u32(built.directory(12), built.section_rvas[1]).u32(built.directory(12) + 4, 16)
    assert [item.severity for item in _found(_score(built.bytes()), "imports_in_packer_section")] == ["medium"]


# -- boot-native-exemptions, ntoskrnl-basecode-wording -----------------------------------------------

def test_boot_applications_are_exempt_from_no_imports_and_mitigations():
    code = [SectionSpec(b".text", b"\xc3" * 16)]
    assert _found(_score(_clean(imports=[], sections=code).build().bytes()), "no_imports")
    for subsystem in (10, 16):
        assert not _found(_score(_clean(imports=[], sections=code, subsystem=subsystem).build().bytes()), "no_imports")
    plain = _clean(rich=RICH_2019, dll_characteristics=0).build().bytes()
    assert _found(_score(plain), "mitigations_disabled")
    boot = _clean(rich=RICH_2019, dll_characteristics=0, subsystem=16).build().bytes()
    assert not _found(_score(boot), "mitigations_disabled")


def test_native_images_skip_the_base_of_code_check_only():
    def built(subsystem: int, sizes: bool):
        image = _clean(rich=RICH_2019, subsystem=subsystem).build()
        image.u32(image.optional + 20, 0x9000)  # BaseOfCode outside every code section
        if sizes:
            image.u32(image.optional + 4, 0x90000)  # SizeOfCode
        return image.bytes()

    assert "BaseOfCode" in _found(_score(built(3, False)), "header_sizes_inconsistent")[0].detail
    assert not _found(_score(built(1, False)), "header_sizes_inconsistent")
    detail = _found(_score(built(1, True)), "header_sizes_inconsistent")[0].detail
    assert "SizeOfCode" in detail and "BaseOfCode" not in detail


# -- media-resource-entropy ------------------------------------------------------------------------

def test_media_formats_are_recognised_by_their_magic():
    for magic, second_at, second, name in MEDIA_MAGICS:
        sample = media_samples(bytes(12))[name]
        sample = magic + sample[len(magic):]  # GIF87a and GIF89a share one sample
        head = bytearray(sample[:16])
        assert head.startswith(magic) and (second_at < 0 or head[second_at:second_at + len(second)] == second)
        assert media_format(sample, 0, len(sample)) == name
    riff = b"RIFF\x04\x00\x00\x00XXXX"
    assert media_format(riff, 0, len(riff)) == ""  # a RIFF container of another type is not named
    png = media_png(bytes(12))
    assert media_format(png, -1, len(png)) == "" and media_format(png, len(png), 8) == ""
    assert media_format(b".." + png, 2, len(png)) == "PNG image"
    assert media_format(png, 0, 4) == ""  # the resource is shorter than the magic


def test_compressed_media_resources_are_not_payloads():
    noise = make_noise(77, 8192)
    png = media_png(noise)
    mof = b"FOMB" + struct.pack("<III", 1, len(noise), 4 * len(noise)) + noise
    data = _clean(resources=[("IMAGE", 1, 1033, png), (10, "MOFDATA", 1033, mof), ("BLOB", 2, 0, noise)]).build().bytes()
    found = _score(data)
    payload = _found(found, "high_entropy_resource")[0]
    assert payload.detail.startswith("1 RCDATA or custom resource(s)") and "BLOB/2/0" in payload.detail
    media = _found(found, "compressed_media_resource")[0]
    assert media.severity == "info" and "PNG image" in media.detail and "binary MOF data" in media.detail
    report = triage(data, now=NOW)
    kinds = {item.name: item.kind for item in report.resources}
    assert kinds == {"1": "PNG image", "MOFDATA": "binary MOF data", "2": "high entropy"}
    assert report_from_json(report_to_json(report)) == report
    only_media = _clean(resources=[("IMAGE", 1, 1033, png)]).build().bytes()
    assert not _found(_score(only_media), "high_entropy_resource")


def test_media_resources_get_no_tag():
    noise = make_noise(78, 8192)
    data = _clean(resources=[("IMAGE", 1, 1033, media_png(noise)), ("BLOB", 2, 0, noise)]).build().bytes()
    info = parse_pe(data)
    raw = bn.BinaryView(data, start=0, view_type="Raw", filename="sample.exe")
    pe = bn.BinaryView(bytes(info.optional_header.size_of_image), start=info.image_base, view_type="PE",
                       parent_view=raw, image_base=info.image_base)
    report = triage(data, now=NOW)
    texts = [text for _, text in adapter._tag_points(pe, report)]
    assert any("BLOB/2/0: high entropy" in text for text in texts)
    assert not any("PNG" in text for text in texts)


# -- cap-not-malformed ----------------------------------------------------------------------------

def test_the_export_cap_alone_is_a_parser_limit(monkeypatch):
    assert exports_module.MAX_EXPORTS == exports_module.MAX_ORDINALS  # every possible ordinal is read
    data = _clean(dll=True, exports=["A", "B", "C"]).build().bytes()
    monkeypatch.setattr(exports_module, "MAX_EXPORTS", 2)
    found = _score(data)
    assert not _found(found, "export_table_malformed")
    limit = _found(found, "parser_limit_reached")[0]
    assert limit.severity == "info" and "3 exports declared; only the first 2 are read" in limit.detail
    built = _clean(dll=True, exports=["A", "B", "C"]).build()
    built.u32(built.raw_of["edata"] + 24, 7)  # NumberOfNames above NumberOfFunctions: damage as well
    found = _score(built.bytes())
    assert "3 exports declared" in _found(found, "export_table_malformed")[0].detail
    assert _found(found, "parser_limit_reached")


def test_the_resource_cap_alone_is_a_parser_limit(monkeypatch):
    items = [(10, index, 1033, bytes([index]) * 8) for index in range(1, 5)]
    data = _clean(resources=items).build().bytes()
    monkeypatch.setattr(resources_module, "MAX_RESOURCES", 3)
    found = _score(data)
    assert not _found(found, "resource_tree_malformed")
    assert "more than 3 resources" in _found(found, "parser_limit_reached")[0].detail


def test_the_import_cap_is_a_parser_limit_and_exact_tables_are_complete(monkeypatch):
    data = _clean(imports=[("A.dll", ["a", "b", "c"])]).build().bytes()
    monkeypatch.setattr(parser_module, "MAX_IMPORTED_FUNCTIONS", 3)
    info = parse_pe(data)  # exactly at the cap, terminated: complete
    assert info.import_count == 3 and not info.imports_truncated and not info.limits
    assert not any("imported functions" in text for text in info.warnings)
    two = _clean(imports=[("A.dll", ["a", "b", "c"]), ("B.dll", ["d"])]).build().bytes()
    info = parse_pe(two)  # the cap is reached after a whole DLL and another descriptor follows
    assert info.imports_truncated and [dll.name for dll in info.imports] == ["A.dll"]
    assert info.limits == ("more than 3 imported functions; the rest are ignored",)
    found = _score(two)
    assert not _found(found, "malformed_structure")
    assert "imports: more than 3 imported functions" in _found(found, "parser_limit_reached")[0].detail
    monkeypatch.setattr(parser_module, "MAX_IMPORTED_FUNCTIONS", 2)
    info = parse_pe(data)  # cut inside the DLL
    assert info.imports_truncated and info.limits and info.limits[0].startswith("import descriptor 0 (A.dll): more than 2")


def test_the_delay_import_cap_at_a_whole_dll(monkeypatch):
    monkeypatch.setattr(parser_module, "MAX_IMPORTED_FUNCTIONS", 1)
    info = parse_pe(PEBuilder(delay_imports=[("A.dll", ["a"])]).build().bytes())
    assert not info.delay_imports_truncated and not info.limits
    info = parse_pe(PEBuilder(delay_imports=[("A.dll", ["a"]), ("B.dll", ["b"])]).build().bytes())
    assert info.delay_imports_truncated and info.limits == ("more than 1 imported functions; the rest are ignored",)
    monkeypatch.setattr(parser_module, "MAX_IMPORTED_FUNCTIONS", 0x2000)
    monkeypatch.setattr(parser_module, "MAX_IMPORT_DESCRIPTORS", 1)
    info = parse_pe(PEBuilder(delay_imports=[("A.dll", ["a"]), ("B.dll", ["b"])]).build().bytes())
    assert info.limits == ("only the first 1 delay-import descriptors are read",)


def test_limit_notices_are_recorded_once_even_when_the_list_is_full(monkeypatch):
    warnings = parser_module._Warnings()
    warnings.limit("cap")
    warnings.limit("cap")
    assert warnings.items == ["cap", "cap"] and warnings.limits == ["cap"]
    monkeypatch.setattr(parser_module, "MAX_WARNINGS", 0)
    full = parser_module._Warnings()
    full.limit("dropped")
    assert full.limits == ["dropped"] and full.items == [] and full.dropped == 0


# -- imphash-truncated, marker-scan-cap-reported ------------------------------------------------------

def test_the_imphash_of_a_capped_import_table_is_marked(monkeypatch):
    data = _clean(imports=[("A.dll", ["a", "b", "c"])]).build().bytes()
    complete = triage(data, now=NOW)
    assert imphash_note(complete) == "" and "incomplete" not in render_text(complete)
    monkeypatch.setattr(parser_module, "MAX_IMPORTED_FUNCTIONS", 2)
    report = triage(data, now=NOW)
    assert report.imports_truncated and imphash_note(report).startswith("incomplete")
    row = next(line for line in render_text(report).splitlines() if line.startswith("  Imphash: "))
    assert row == f"  Imphash: {report.imphash} ({imphash_note(report)})"
    assert imphash_note(dataclasses.replace(report, imphash="")) == ""


def test_large_files_say_that_markers_were_searched_in_part(monkeypatch):
    report = triage(_clean().build().bytes(), now=NOW)
    assert limit_notes(report) == []
    monkeypatch.setattr(render_module, "MAX_MARKER_SCAN", report.file_size - 1)
    notes = limit_notes(report)
    assert len(notes) == 1 and f"of the {report.file_size:,}-byte file only" in notes[0]
    assert notes[0] in render_text(report)
    assert render_markdown(report).splitlines()[4] == render_module.md_escape(notes[0])
    assert limit_notes(dataclasses.replace(report, error="not a PE image")) == []


def test_the_limits_are_logged_at_warn_level(monkeypatch):
    data = _clean(imports=[("A.dll", ["a", "b", "c"])]).build().bytes()
    monkeypatch.setattr(parser_module, "MAX_IMPORTED_FUNCTIONS", 2)
    report = triage(data, "big.exe", now=NOW)
    adapter.log_limits(dataclasses.replace(report, user_content_unchecked=4))
    warned = [text for level, text, _ in bn.LOG if level == "warn"]
    assert any(text.startswith("big.exe: 4 user content signature(s) were not checked") for text in warned)
    assert any(text.startswith("big.exe: The imphash is incomplete") for text in warned)


# -- user-sig-single-pass ------------------------------------------------------------------------------

def _content_database(*needles: str):
    return parse_user_database(json.dumps({"signatures": [{"name": f"S{index}", "content": needle}
                                                           for index, needle in enumerate(needles)]}), "u.json")


def test_identical_content_signatures_are_searched_once(monkeypatch):
    data = _with_data(b"MARKER-ONE")
    calls = []
    real = signatures_module._find

    def counting(scan, needle, *args, **kwargs):
        if needle in (b"MARKER-ONE", b"MISSING"):
            calls.append(needle)
        return real(scan, needle, *args, **kwargs)

    monkeypatch.setattr(signatures_module, "_find", counting)
    database = _content_database("MARKER-ONE", "MARKER-ONE", "MISSING", "MISSING", "MARKER-ONE")
    names = {item.name for item in _detect(data, user_signatures=database)}
    assert names >= {"S0", "S1", "S4"} and not names & {"S2", "S3"}
    assert sorted(calls) == [b"MARKER-ONE", b"MISSING"]


def test_the_content_search_budget_is_reported(monkeypatch):
    data = _with_data(b"MARKER-ONE")
    monkeypatch.setattr(signatures_module, "CONTENT_SEARCH_BUDGET", 1)
    database = _content_database("MARKER-ONE", "MISSING", "OTHER", "MARKER-ONE")
    unchecked = []
    names = {item.name for item in _detect(data, user_signatures=database, unchecked=unchecked)}
    assert {"S0", "S3"} <= names and unchecked == [2]  # MISSING and OTHER were never searched
    assert {"S0"} <= {item.name for item in _detect(data, user_signatures=database)}  # no list: still runs
    report = triage(data, now=NOW, user_signatures=database)
    assert report.user_content_unchecked == 2
    assert any("2 user content signature(s) were not checked" in note for note in limit_notes(report))
    assert report_from_json(report_to_json(report)) == report
    assert triage(data, now=NOW).user_content_unchecked == 0


def test_the_unchecked_count_is_optional_and_validated():
    document = report_to_dict(triage(PEBuilder().build().bytes(), now=NOW))
    assert document["user_content_unchecked"] == 0
    del document["user_content_unchecked"]
    assert report_from_dict(document).user_content_unchecked == 0
    for bad in (-1, True, "3", 1 << 33):
        document["user_content_unchecked"] = bad
        with pytest.raises(ParseError):
            report_from_dict(document)


# -- dotnet-r2r-nativeaot, toolchain-imports -----------------------------------------------------------

def test_readytorun_assemblies_are_named():
    built = PEBuilder(clr=True, sections=[SectionSpec(b".text", b"\xc3"),
                                          SectionSpec(b".rdata", b"RTR\x00" + struct.pack("<HH", 9, 2) + bytes(8),
                                                      SCN_DATA)]).build()
    plain = built.bytes()
    assert _detection(plain, ".NET ReadyToRun") is None
    built.u32(built.raw_of["clr"] + 0x40, built.section_rvas[1]).u32(built.raw_of["clr"] + 0x44, 16)
    found = _detection(built.bytes(), ".NET ReadyToRun")
    assert found.confidence == 0.9 and "format 9.2" in found.evidence[0]
    assert _detection(built.bytes(), ".NET ReadyToRun", ) is not None
    assert detect_packer_compiler(parse_pe(built.bytes())) is not None  # header-only triage skips the check
    built.u32(built.raw_of["clr"] + 0x40, 0x7FFF0000)  # not backed by the file
    assert _detection(built.bytes(), ".NET ReadyToRun") is None


def test_native_aot_and_runtime_imports():
    data = PEBuilder(exports=["DotNetRuntimeDebugHeader", "Other"]).build().bytes()
    assert _detection(data, ".NET Native AOT").confidence == 0.9
    assert _detection(PEBuilder(exports=["Other"]).build().bytes(), ".NET Native AOT") is None
    cases = [("swiftCore.dll", "Swift", 0.8), ("libmmd.dll", "Intel C++/Fortran", 0.6),
             ("svml_dispmd.dll", "Intel C++/Fortran", 0.6), ("LIBIFCOREMD.DLL", "Intel Fortran", 0.8),
             ("libgfortran-5.dll", "GNU Fortran", 0.8)]
    for dll, name, confidence in cases:
        found = _detection(PEBuilder(imports=[(dll, ["f"])]).build().bytes(), name)
        assert found is not None and found.confidence == confidence and found.category == "compiler", dll
    assert _detection(PEBuilder(imports=[("libgfortran.dll", ["f"])]).build().bytes(), "GNU Fortran") is None


# -- pyinstaller-cookie ----------------------------------------------------------------------------------

def _cookie(version: int, library: bytes = b"python312.dll", archive: bytes = b"\x00" * 64,
            toc: tuple = (16, 32), legacy: bool = False) -> bytes:
    size = len(PYINSTALLER_MAGIC) + 16 + (0 if legacy else 64)
    length = len(archive) + size
    body = PYINSTALLER_MAGIC + struct.pack(">IIii", length, toc[0], toc[1], version)
    if not legacy:
        body += library.ljust(64, b"\x00")
    return archive + body


def test_the_pyinstaller_cookie_is_decoded():
    data = PEBuilder(overlay=_cookie(312)).build().bytes()
    cookie = find_pyinstaller_cookie(data)
    assert (cookie.python_version, cookie.python_library, cookie.toc_offset, cookie.toc_length) == (
        "3.12", "python312.dll", 16, 32)
    assert cookie.archive_length == 64 + 88
    found = _detection(data, "PyInstaller")
    assert any(text.startswith("archive cookie: Python 3.12 (python312.dll), archive of 152 bytes") for text in found.evidence)
    legacy = find_pyinstaller_cookie(PEBuilder(overlay=_cookie(27, legacy=True)).build().bytes())
    assert (legacy.python_version, legacy.python_library) == ("2.7", "")


@pytest.mark.parametrize("kwargs", [dict(version=412), dict(version=-5), dict(version=7), dict(toc=(80, 100)),
                                    dict(toc=(0, 0)), dict(toc=(0, -8)), dict(toc=(0xFFFFFFFF, 8))])
def test_inconsistent_cookies_give_only_the_offset(kwargs):
    data = PEBuilder(overlay=_cookie(**{"version": 312, **kwargs})).build().bytes()
    cookie = find_pyinstaller_cookie(data)
    assert cookie is not None and cookie.python_version == "" and cookie.archive_length == 0


def test_cookie_edge_cases():
    assert decode_pyinstaller_cookie(PYINSTALLER_MAGIC + b"\x00" * 4, 0).python_version == ""  # cut off
    assert decode_pyinstaller_cookie(b"", -1).offset == -1
    blob = _cookie(311, library=b"py\x01thon.dll")  # an unprintable library name is not shown
    assert decode_pyinstaller_cookie(blob, blob.index(PYINSTALLER_MAGIC)).python_library == ""
    long_archive = b"\x00" * 10 + PYINSTALLER_MAGIC + struct.pack(">IIii", 10_000, 0, 8, 311)
    assert decode_pyinstaller_cookie(long_archive, 10).python_version == ""  # the archive would start before the file


def test_cookie_decoding_fuzz():
    rng = random.Random(2026)
    seed = _cookie(312)
    for _ in range(2500):
        mutated = bytearray(seed)
        for _ in range(rng.randint(1, 6)):
            choice = rng.random()
            if choice < 0.5:
                position = rng.randrange(len(mutated))
                mutated[position] ^= 1 << rng.randrange(8)
            elif choice < 0.7:
                del mutated[rng.randrange(len(mutated)):]
                if not mutated:
                    mutated = bytearray(b"\x00")
            else:
                field = len(seed) - 88 + 8 + 4 * rng.randrange(4)
                if field + 4 <= len(mutated):
                    mutated[field:field + 4] = struct.pack(">I", rng.choice((0, 1, 0x7FFFFFFF, 0xFFFFFFFF,
                                                                             rng.getrandbits(32))))
        data = bytes(mutated)
        position = data.rfind(PYINSTALLER_MAGIC)
        cookie = decode_pyinstaller_cookie(data, position if position >= 0 else rng.randrange(-4, len(data) + 4))
        if cookie.python_version:
            major = int(cookie.python_version.split(".")[0])
            assert major in (2, 3)
            assert 0 <= cookie.toc_offset and 0 < cookie.toc_length
            assert cookie.toc_offset + cookie.toc_length <= cookie.archive_length
            assert cookie.archive_length <= len(data)
        assert find_pyinstaller_cookie(data) is None or find_pyinstaller_cookie(data).offset == position


# -- batch-cap-count -----------------------------------------------------------------------------------

def test_batch_counts_in_every_form():
    result = BatchResult("C:/x", skipped=(("f.exe", "not examined: the folder holds more than 2 files "
                                                    "(this and later files were skipped)"),),
                         not_examined=7, not_pe=3)
    status = result.status()
    assert "At least 7 further file(s) were not examined" in status and "3 file(s) without an MZ header" in status
    assert "At least 7 further" in batch_to_markdown(result)
    assert "at least 7 further file(s) were not examined" in batch_to_csv(result)
    document = batch_to_dict(result)
    assert document["not_examined"] == 7 and document["not_pe"] == 3
    plain = BatchResult("C:/x", skipped=(("g.exe", "larger than the size limit"),), not_examined=7)
    assert "further file(s) were not examined" not in batch_to_csv(plain)
    assert "further" not in BatchResult("C:/x").status() and "MZ" not in BatchResult("C:/x").status()


def _sample() -> bytes:
    return PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])]).build().bytes()


def test_folder_triage_counts_the_files_it_leaves_out(plugin_env, tmp_path, monkeypatch):
    for index in range(3):
        (tmp_path / f"{index}.exe").write_bytes(_sample())
    sub = tmp_path / "zsub"
    sub.mkdir()
    for index in range(4):
        (sub / f"{index}.txt").write_bytes(b"text")
    (tmp_path / "note.txt").write_bytes(b"not a PE file")
    monkeypatch.setattr(plugin_env, "MAX_BATCH_FILES", 2)
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    assert len(task.rows) == 2 and len(task.skipped) == 1
    assert task.not_examined == 1 + 4  # after the skipped 2.exe: note.txt and the four files in zsub
    assert task.result.not_examined == 5 and "At least 5 further file(s)" in task.render()[1]
    monkeypatch.setattr(plugin_env, "MAX_COUNTED_FILES", 3)
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    assert task.not_examined == 3
    monkeypatch.setattr(plugin_env, "MAX_BATCH_FILES", 100)
    task = plugin_env.BatchTask(object(), str(tmp_path), plugin_env.read_config(), show=False)
    task.start()
    assert task.not_examined == 0 and task.not_pe == 5 and len(task.rows) == 3
    assert "5 file(s) without an MZ header were ignored" in task.result.status()
    assert json.loads(json.dumps(batch_to_dict(task.result)))["not_pe"] == 5


# -- clear-tag-count-and-orphans ---------------------------------------------------------------------

def _views(data: bytes):
    info = parse_pe(data)
    raw = bn.BinaryView(data, start=0, view_type="Raw", filename=r"C:\samples\sample.exe")
    pe = bn.BinaryView(bytes(info.optional_header.size_of_image), start=info.image_base, view_type="PE",
                       parent_view=raw, image_base=info.image_base)
    return raw, pe


def _annotated():
    data = PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])], tls_callbacks=[0x1004, 0x1010]).build().bytes()
    _, pe = _views(data)
    report, applied = adapter.run_triage(pe, now=NOW)
    return pe, report, applied


def test_clear_counts_only_the_tags_it_removes():
    pe, report, applied = _annotated()
    assert len(applied.tags) >= 2
    pe.remove_user_data_tags_of_type(applied.tags[0], adapter.TAG_TYPE)  # removed by hand before the clear
    result = adapter.clear_annotations(pe)
    assert result.tags == len(applied.tags) - 1 and pe.tags == {}


def test_clear_with_an_unreadable_report_sweeps_the_view():
    pe, report, applied = _annotated()
    pe.create_tag_type("Mine", "x")
    pe.add_tag(report.entry_va, "Mine", "kept")
    pe.set_comment_at(0x1234, "analyst note")
    pe.set_comment_at(report.entry_va, "analyst\n" + pe.get_comment_at(report.entry_va))
    pe.metadata[adapter.STATE_KEY] = "{broken"
    transactions = pe.transactions
    result = adapter.clear_annotations(pe)
    assert result == adapter.ClearResult(True, len(applied.comments), len(applied.tags))
    assert pe.transactions == transactions + 1
    assert pe.get_comment_at(report.entry_va) == "analyst" and pe.get_comment_at(0x1234) == "analyst note"
    assert [tag.data for tag in pe.get_tags_at(report.entry_va)] == ["kept"]
    assert all(tag.type.name != adapter.TAG_TYPE for _, tag in pe.get_tags())
    assert adapter.STATE_KEY not in pe.metadata


def test_the_sweep_tolerates_views_without_listings(monkeypatch):
    pe, _, _ = _annotated()
    pe.metadata[adapter.STATE_KEY] = "{broken"
    monkeypatch.setattr(pe, "get_tags", None)
    monkeypatch.setattr(type(pe), "address_comments", property(lambda self: None))
    assert adapter.clear_annotations(pe) == adapter.ClearResult(True, 0, 0)
    assert adapter._has_triage_tag(object(), 0)  # no get_tags_at: the stored address is trusted
