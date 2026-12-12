from __future__ import annotations

import random
import struct

import pytest

from noise import noise as make_noise
from pe_builder import SCN_BSS, SCN_CODE, SCN_DATA, SCN_RDATA, SCN_RWX, PEBuilder, SectionSpec
from pe_triage.core import anomalies as anomalies_module
from pe_triage.core.anomalies import (
    PE_EPOCH,
    SEVERITIES,
    SEVERITY_WEIGHTS,
    Anomaly,
    anomaly_score,
    score_anomalies,
)
from pe_triage.core import pe_parser
from pe_triage.core.pe_parser import parse_pe

NOW = 1_800_000_000  # 2027-01-15, fixed so the timestamp checks are reproducible
CLEAN_IMPORTS = [("KERNEL32.dll", ["ExitProcess", "GetModuleHandleW", "CreateFileW", "ReadFile", "WriteFile",
                                    "CloseHandle", "GetLastError", "HeapAlloc", "HeapFree", "GetProcessHeap"])]


def _score(data: bytes, **options):
    return score_anomalies(parse_pe(data), data, now=options.pop("now", NOW), **options)


def _names(found):
    return [item.name for item in found]


def _get(found, name) -> Anomaly:
    for item in found:
        if item.name == name:
            return item
    raise AssertionError(f"{name} not in {_names(found)}")


def _clean(**options) -> PEBuilder:
    defaults = dict(imports=CLEAN_IMPORTS, checksum="auto", relocations=True)
    defaults.update(options)
    return PEBuilder(**defaults)


def test_a_clean_image_has_no_anomalies():
    assert _score(_clean().build().bytes()) == []
    assert _score(_clean(pe32_plus=True, dll=True, exports=["Run"]).build().bytes()) == []


def test_score_and_weights():
    assert set(SEVERITY_WEIGHTS) == set(SEVERITIES)
    assert anomaly_score([]) == 0
    assert anomaly_score([Anomaly("a", "low", ""), Anomaly("b", "medium", ""), Anomaly("c", "high", "")]) == 50
    assert anomaly_score([Anomaly("a", "info", "")]) == 0
    assert anomaly_score([Anomaly(f"x{index}", "high", "") for index in range(4)]) == 100
    assert anomaly_score([Anomaly("x", "unknown", "")]) == 0
    # one check counts once at its strongest severity; repeats add a quarter each, up to 1.5 times its weight
    assert anomaly_score([Anomaly("x", "high", "")] * 5) == 45
    assert anomaly_score([Anomaly("x", "high", ""), Anomaly("x", "low", "")]) == 31
    assert anomaly_score([Anomaly("x", "medium", "")] * 2) == 18
    assert anomaly_score([Anomaly("x", "low", ""), Anomaly("x", "high", "")]) == 31


def test_writable_and_executable_section():
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16, SCN_RWX)]).build().bytes()
    found = _get(_score(data), "wx_section")
    assert found.severity == "high"
    assert "#0 .text" in found.detail


def test_section_table_checks():
    data = _clean(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b"\x01bad", b"x", SCN_DATA),
                            SectionSpec(b"", b"y", SCN_DATA)]).build().bytes()
    found = _get(_score(data), "unusual_section_names")
    assert found.severity == "low"
    assert "2 section(s)" in found.detail and "'\\x01bad'" in found.detail and "(unnamed)" in found.detail
    built = _clean(sections=[SectionSpec(b".text", b"\xc3" * 0x200)]).build()
    built.u16(built.coff + 2, 0)
    found = _score(built.bytes())
    assert "no_sections" in _names(found)
    many = _clean(sections=[SectionSpec(b".s%d" % index, b"\xc3") for index in range(97)]).build().bytes()
    assert _get(_score(many), "many_sections").severity == "medium"


def test_raw_data_beyond_the_file():
    built = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".data", b"d" * 16, SCN_DATA, raw_size=0x10000)])
    data = built.build().bytes()
    found = _get(_score(data[:0x1000]), "section_beyond_file")
    assert found.severity == "medium" and "#1 .data" in found.detail


def test_executable_section_without_or_with_little_file_data():
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16),
                            SectionSpec(b"UPX0", b"", SCN_RWX, virtual_size=0x8000, raw_size=0)]).build().bytes()
    assert _get(_score(data), "executable_without_file_data").severity == "medium"
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16, virtual_size=0x10000)]).build().bytes()
    assert _get(_score(data), "executable_size_inflated").severity == "low"


def test_overlapping_sections():
    data = _clean(sections=[SectionSpec(b".a", b"\xc3" * 16, virtual_size=0x3000),
                            SectionSpec(b".b", b"b" * 16, SCN_DATA, virtual_address=0x2000)]).build().bytes()
    found = _score(data)
    assert _get(found, "sections_overlap_in_memory").severity == "medium"
    built = _clean(sections=[SectionSpec(b".a", b"\xc3" * 16), SectionSpec(b".b", b"b" * 16, SCN_DATA)]).build()
    built.u32(built.section_header(1) + 20, built.section_raw[0])  # .b shares .a's raw data
    assert _get(_score(built.bytes()), "sections_share_file_data").severity == "low"


def test_size_of_image_alignment_and_directory_count():
    data = _clean(size_of_image=0x1000).build().bytes()
    assert _get(_score(data), "size_of_image_too_small").severity == "medium"
    data = _clean(file_alignment=0x300).build().bytes()
    found = _get(_score(data), "invalid_alignment")
    assert "FileAlignment 0x300 is not a power of two" in found.detail
    data = _clean(section_alignment=0x100, file_alignment=0x200).build().bytes()
    found = _get(_score(data), "invalid_alignment")
    assert "smaller than FileAlignment" in found.detail
    data = _clean(file_alignment=0x100).build().bytes()
    assert "outside 0x200..0x10000" in _get(_score(data), "invalid_alignment").detail
    data = _clean(section_alignment=0x1800).build().bytes()
    assert "SectionAlignment 0x1800 is not a power of two" in _get(_score(data), "invalid_alignment").detail
    data = _clean(number_of_rva_and_sizes=10).build().bytes()
    assert _get(_score(data), "unusual_directory_count").severity == "low"


def test_entry_point_checks():
    assert _get(_score(_clean(entry_rva=0).build().bytes()), "entry_point_zero").severity == "medium"
    assert "entry_point_zero" not in _names(_score(_clean(entry_rva=0, dll=True).build().bytes()))
    assert _get(_score(_clean(entry_rva=0x90000).build().bytes()), "entry_outside_image").severity == "high"
    assert _get(_score(_clean(entry_rva=0x40).build().bytes()), "entry_in_headers").severity == "high"


def test_entry_point_outside_sections_and_code():
    gap = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".data", b"d", SCN_DATA, virtual_address=0x5000)],
                 entry_rva=0x3000).build().bytes()
    assert _get(_score(gap), "entry_outside_sections").severity == "high"
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".data", b"\xc3" * 16, SCN_DATA)],
                  entry=(1, 0), imports=[], relocations=False).build().bytes()
    found = _score(data)
    assert _get(found, "entry_outside_code").severity == "high"
    assert _get(found, "entry_in_writable_section").severity == "medium"
    assert _get(found, "entry_in_last_section").severity == "low"
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16, SCN_BSS & ~0x80 | 0x40000000 | 0x20)]).build().bytes()
    assert "entry_outside_code" not in _names(_score(data))  # CNT_CODE without MEM_EXECUTE counts as code


def test_entry_point_without_file_data():
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16, virtual_size=0x2000)], entry=(0, 0x1800)).build().bytes()
    assert _get(_score(data), "entry_not_in_file").severity == "high"


def test_checksum_checks():
    assert "checksum_mismatch" not in _names(_score(_clean(checksum=None).build().bytes()))
    found = _get(_score(_clean(checksum=0x1234).build().bytes()), "checksum_mismatch")
    assert found.severity == "low" and "stored checksum 0x1234" in found.detail
    driver = _clean(checksum=0x1234, subsystem=1).build().bytes()
    assert _get(_score(driver), "checksum_mismatch").severity == "medium"
    driver = _clean(checksum=0x1234, imports=[("ntoskrnl.exe", ["IoCreateDevice"])]).build().bytes()
    assert "drivers need a valid checksum" in _get(_score(driver), "checksum_mismatch").detail


def test_checksum_passthrough():
    data = _clean(checksum=0x1234).build().bytes()
    assert "checksum_mismatch" not in _names(score_anomalies(parse_pe(data), data, now=NOW, computed_checksum=0x1234))


@pytest.mark.parametrize(
    "timestamp, name, severity",
    [
        (0, "timestamp_zero", "low"),
        (0xFFFFFFFF, "timestamp_max", "medium"),
        (NOW + 10 * 86400, "timestamp_future", "medium"),
        (PE_EPOCH - 1, "timestamp_before_1993", "low"),
    ],
)
def test_timestamp_checks(timestamp, name, severity):
    found = _get(_score(_clean(timestamp=timestamp).build().bytes()), name)
    assert found.severity == severity


def test_timestamp_tolerances_and_details():
    assert _score(_clean(timestamp=NOW + 3600).build().bytes()) == []
    found = _get(_score(_clean(timestamp=0x2A425E19).build().bytes()), "timestamp_before_1993")
    assert found.detail == "the COFF timestamp 0x2a425e19 (1992-06-19 22:22:17 UTC) predates the PE format"
    found = _get(_score(_clean(timestamp=NOW + 10 * 86400).build().bytes()), "timestamp_future")
    assert "2027-01-25" in found.detail


def test_debug_timestamp_mismatch_and_reproducible_builds():
    data = _clean(pdb_path="x.pdb", debug_timestamp=0x11111111).build().bytes()
    found = _get(_score(data), "timestamp_mismatch")
    assert "0x11111111" in found.detail
    assert "timestamp_mismatch" not in _names(_score(_clean(pdb_path="x.pdb").build().bytes()))
    data = _clean(repro=True, timestamp=0xF0000000, debug_timestamp=0xF0000000).build().bytes()
    found = _score(data)
    assert _names(found) == ["reproducible_build"]
    assert found[0].severity == "info"


def test_entropy_and_import_checks():
    noise = make_noise(206, 0x2000)
    packed = PEBuilder(imports=[("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress"])], checksum="auto",
                       sections=[SectionSpec(b".text", b"\xc3" * 64), SectionSpec(b".packed", noise, SCN_CODE)])
    found = _score(packed.build().bytes())
    assert _get(found, "high_entropy_section").severity == "medium"
    few = _get(found, "few_imports_high_entropy")
    assert few.severity == "high" and "only 2 imported function(s)" in few.detail
    assert _get(found, "dynamic_import_resolution").severity == "low"
    data_section = _clean(sections=[SectionSpec(b".text", b"\xc3" * 64), SectionSpec(b".rsrc", noise, SCN_RDATA)])
    found = _score(data_section.build().bytes())
    assert _get(found, "high_entropy_section").severity == "low"
    assert "few_imports_high_entropy" not in _names(found)
    assert "high_entropy_section" not in _names(_score(data_section.build().bytes(), entropy_threshold=8.0))


def test_missing_imports():
    assert _get(_score(PEBuilder(checksum="auto").build().bytes()), "no_imports").severity == "medium"
    assert _get(_score(PEBuilder(checksum="auto", dll=True).build().bytes()), "no_imports").severity == "low"
    resource_only = PEBuilder(checksum="auto", dll=True, entry_rva=0, sections=[SectionSpec(b".rsrc", b"r", SCN_RDATA)])
    assert _score(resource_only.build().bytes()) == []
    managed = PEBuilder(checksum="auto", clr=True, imports=[("mscoree.dll", ["_CorExeMain"])])
    assert _score(managed.build().bytes()) == []


def test_section_entropy_passthrough():
    data = _clean().build().bytes()
    found = score_anomalies(parse_pe(data), data, now=NOW, section_entropies=[7.9, 0.0])
    assert _get(found, "high_entropy_section").severity == "medium"


def test_overlay_checks():
    found = _get(_score(_clean(overlay=b"tail" * 10).build().bytes()), "overlay")
    assert found.severity == "low" and found.detail.startswith("40 byte(s)")
    found = _get(_score(_clean(overlay=make_noise(239, 8192)).build().bytes()), "overlay")
    assert found.severity == "medium"
    assert "overlay" not in _names(_score(_clean(certificate=b"\x30" * 64).build().bytes()))
    found = _get(_score(_clean(overlay=b"x" * 8, certificate=b"\x30" * 64).build().bytes()), "overlay")
    assert "besides the certificate table" in found.detail
    found = _get(_score(_clean(symbol_table=(1, b"\x00" * 18 + struct.pack("<I", 8) + b"abcd"), overlay=b"zz").build().bytes()),
                 "overlay")
    assert found.detail.startswith("2 byte(s)") and "COFF symbol table" in found.detail
    assert "overlay" not in _names(_score(_clean(symbol_table=(1, b"\x00" * 18 + struct.pack("<I", 4))).build().bytes()))


def test_certificate_outside_the_file():
    built = _clean(certificate=b"\x30" * 64).build()
    built.u32(built.directory(4) + 4, 0x100000)
    assert _get(_score(built.bytes()), "certificate_outside_file").severity == "low"


def test_tls_checks():
    found = _score(_clean(tls_callbacks=[0x1000, 0x1001]).build().bytes())
    assert _get(found, "tls_callbacks").detail.startswith("2 TLS callback(s)")
    many = _get(_score(_clean(tls_callbacks=[0x1000 + index for index in range(10)]).build().bytes()), "tls_callbacks")
    assert many.detail.endswith(", ...")
    built = _clean(tls_callbacks=[0x90000, 0x2000]).build()
    found = _score(built.bytes())
    assert _get(found, "tls_callback_outside_image").severity == "high"
    assert _get(found, "tls_callback_not_code").severity == "high"  # 0x2000 is the .idata section
    found = _score(_clean(tls_callbacks=[0x1000], tls_callbacks_va=0x1000).build().bytes())
    assert "outside the image" in _get(found, "tls_callbacks_incomplete").detail
    built = _clean(directories={9: (0x7FFF0000, 24)}).build()
    assert _get(_score(built.bytes()), "tls_unreadable").severity == "medium"
    # a callback in the headers lies in no section
    found = _score(_clean(tls_callbacks=[0x10]).build().bytes())
    assert "lies in no section" in _get(found, "tls_callback_not_code").detail


def test_rich_header_checks():
    assert _score(_clean(rich=[(0x104, 30148, 3)]).build().bytes()) == []
    found = _get(_score(_clean(rich=[(0x104, 30148, 3)], rich_key=0xABCDEF01).build().bytes()), "rich_checksum_invalid")
    assert found.severity == "medium" and "0xabcdef01" in found.detail
    data = _clean().build().bytes()
    # data that is not the parsed buffer does not break the check
    assert score_anomalies(parse_pe(data), b"XX" + data[2:], now=NOW) == score_anomalies(parse_pe(data), b"XX" + data[2:], now=NOW)


def test_parser_warnings_become_anomalies(monkeypatch):
    monkeypatch.setattr(pe_parser, "MAX_IMPORT_FAILURES", 100)
    built = _clean().build()
    built.u32(built.optional + 92, 40)
    found = _get(_score(built.bytes()), "malformed_structure")
    assert "NumberOfRvaAndSizes is 40" in found.detail
    built = PEBuilder(checksum="auto", imports=[("D%d.dll" % index, ["f"]) for index in range(14)]).build()
    raw = built.raw_of["idata"]
    for index in range(13):
        built.u32(raw + 20 * index + 12, 0x7FFF0000 + index)
    found = [item for item in _score(built.bytes()) if item.name == "malformed_structure"]
    assert len(found) == 11
    assert found[-1].detail.endswith("more structural problem(s)")


def test_results_are_ordered_capped_and_reproducible(monkeypatch):
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16, SCN_RWX)], timestamp=0, overlay=b"x").build().bytes()
    found = _score(data)
    ranks = [SEVERITIES.index(item.severity) for item in found]
    assert ranks == sorted(ranks, reverse=True)
    assert found == _score(data)
    monkeypatch.setattr(anomalies_module, "MAX_PER_CHECK", 2)
    many = _clean(sections=[SectionSpec(b".s%d" % index, b"\xc3", SCN_RWX) for index in range(5)]).build().bytes()
    wx = [item for item in _score(many) if item.name == "wx_section"]
    assert len(wx) == 3
    assert wx[-1].severity == "info" and wx[-1].detail == "3 more finding(s) of this kind"
    monkeypatch.setattr(anomalies_module, "MAX_DETAIL", 20)
    found = _get(_score(many), "wx_section")
    assert len(found.detail) == 20 and found.detail.endswith("...")


def test_default_reference_time_is_now():
    data = _clean(timestamp=0xF0000000).build().bytes()
    found = score_anomalies(parse_pe(data), data)
    assert _get(found, "timestamp_future").severity == "medium"


@pytest.mark.parametrize("seed", range(5))
def test_random_section_layouts_do_not_crash(seed):
    rng = random.Random(seed)
    sections = [SectionSpec(b".s%d" % index, rng.randbytes(rng.randint(0, 600)), rng.choice([SCN_CODE, SCN_DATA, SCN_RWX]))
                for index in range(rng.randint(1, 8))]
    data = PEBuilder(sections=sections, imports=CLEAN_IMPORTS).build().bytes()
    assert all(item.severity in SEVERITIES for item in _score(data))


def test_the_hottest_section_is_named():
    noise = bytes(range(256)) * 32  # entropy 8.0
    warm = bytes(range(200)) * 40  # entropy log2(200), about 7.64
    data = PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])], checksum="auto",
                     sections=[SectionSpec(b".a", noise, SCN_CODE), SectionSpec(b".b", warm, SCN_CODE)]).build().bytes()
    found = _score(data)
    assert len([item for item in found if item.name == "high_entropy_section"]) == 2
    assert "section #0 .a has entropy 8.00" in _get(found, "few_imports_high_entropy").detail
