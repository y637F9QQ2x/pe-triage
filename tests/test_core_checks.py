"""The anomaly checks added for headers, directories, CLR, exports, resources, certificates and mitigations."""

from __future__ import annotations

import random
import struct

import pytest

from noise import noise as make_noise
from pe_builder import (
    SCN_CODE,
    SCN_DATA,
    SCN_RDATA,
    SCN_RWX,
    PEBuilder,
    SectionSpec,
    manifest_blob,
    version_info_blob,
    win_certificate,
)
from pe_triage.core.anomalies import anomaly_score, score_anomalies, section_entropies_of
from pe_triage.core.pe_parser import parse_pe

NOW = 1_800_000_000
IMPORTS = [("KERNEL32.dll", ["ExitProcess", "GetModuleHandleW", "CreateFileW", "ReadFile", "WriteFile",
                             "CloseHandle", "GetLastError", "HeapAlloc", "HeapFree", "GetProcessHeap"])]
RICH_2019 = [(0x102, 30133, 1), (0x105, 30133, 20)]


def _clean(**options) -> PEBuilder:
    defaults = dict(imports=IMPORTS, checksum="auto", relocations=True)
    defaults.update(options)
    return PEBuilder(**defaults)


def _score(data: bytes, **options):
    return score_anomalies(parse_pe(data), data, now=NOW, **options)


def _names(found):
    return [item.name for item in found]


def _get(found, name):
    for item in found:
        if item.name == name:
            return item
    raise AssertionError(f"{name} not in {_names(found)}")


def test_the_reference_images_stay_clean():
    assert _score(_clean(rich=RICH_2019).build().bytes()) == []
    assert _score(_clean(pe32_plus=True, dll=True, exports=["Run"], rich=RICH_2019).build().bytes()) == []


# -- score ----------------------------------------------------------------

def test_one_heuristic_repeated_per_section_cannot_saturate_the_score():
    data = _clean(sections=[SectionSpec(b".s%d" % index, b"\xc3" * 16, SCN_RWX) for index in range(4)]).build().bytes()
    found = _score(data)
    assert len([item for item in found if item.name == "wx_section"]) == 4
    assert anomaly_score(found) < 100
    assert anomaly_score([item for item in found if item.name == "wx_section"]) == 45


# -- headers ----------------------------------------------------------------

def test_machine_and_magic_must_agree():
    built = _clean().build()
    built.u16(built.coff, 0x8664)
    assert _get(_score(built.bytes()), "machine_magic_mismatch").severity == "high"
    built = _clean(pe32_plus=True).build()
    built.u16(built.coff, 0x14C)
    assert "PE32+" in _get(_score(built.bytes()), "machine_magic_mismatch").detail


def test_optional_header_size_and_executable_flag():
    built = _clean().build()
    built.u16(built.coff + 16, 224 + 16)
    assert _get(_score(built.bytes()), "optional_header_size_unusual").severity == "medium"
    data = _clean(characteristics=0x0100).build().bytes()
    assert _get(_score(data), "not_executable_image").severity == "medium"


def test_dos_header_placement():
    assert _get(_score(_clean(dos_stub=b"").build().bytes()), "dos_stub_missing").severity == "low"
    built = _clean().build()
    assert built.e_lfanew == 0x80 and built.section_raw[0] == 0x200
    # move the PE header two bytes down (into the zero tail of the DOS stub)
    data = bytearray(built.data[:0x7E] + built.data[0x80:0x200] + b"\x00\x00" + built.data[0x200:])
    struct.pack_into("<I", data, 0x3C, 0x7E)
    found = _score(bytes(data))
    assert "e_lfanew_unaligned" in _names(found)
    # a "tiny PE": the headers start inside the DOS header, so e_lfanew (0x3C) overlaps SizeOfCode (PE + 0x1C)
    built.u32(built.optional + 4, 0x20)
    tiny = bytearray(built.data)
    tiny[0x20:0x20 + 0x180] = built.data[built.e_lfanew:built.e_lfanew + 0x180]
    assert struct.unpack_from("<I", tiny, 0x3C)[0] == 0x20
    assert "inside the 64-byte DOS header" in _get(_score(bytes(tiny)), "pe_header_misplaced").detail


def test_section_layout_checks():
    built = _clean().build()
    built.u32(built.optional + 60, 0x100)  # SizeOfHeaders before the section table ends
    found = _score(built.bytes())
    assert "size_of_headers_too_small" in _names(found)
    built = _clean().build()
    built.u32(built.optional + 60, 0x3F0)
    assert "size_of_headers_unaligned" in _names(_score(built.bytes()))
    built = _clean().build()
    built.u32(built.optional + 56, 0x5100)
    assert "size_of_image_unaligned" in _names(_score(built.bytes()))
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16, raw_pointer=0x500)]).build().bytes()
    assert "raw_pointer_unaligned" in _names(_score(data))
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".data", b"d", SCN_DATA,
                                                                           virtual_address=0x2800)]).build().bytes()
    assert _get(_score(data), "section_address_unaligned").severity == "medium"
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".data", b"d", SCN_DATA,
                                                                           virtual_address=0x5000)]).build().bytes()
    assert "0x2000-0x5000 before #1 .data" in _get(_score(data), "section_gap").detail
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16, virtual_address=0x100)]).build().bytes()
    assert "section_overlaps_headers" in _names(_score(data))


def test_low_alignment_images_skip_the_memory_layout_checks():
    data = _clean(section_alignment=0x200, file_alignment=0x200, imports=[],
                  sections=[SectionSpec(b".text", b"\xc3" * 0x100, virtual_address=0x400, raw_pointer=0x400)]).build()
    names = _names(_score(data.bytes()))
    assert "section_gap" not in names and "section_overlaps_headers" not in names


def test_image_base_checks():
    assert "multiple of 64 KiB" in _get(_score(_clean(image_base=0x401000).build().bytes()), "unusual_image_base").detail
    assert "ImageBase is 0" in _get(_score(_clean(image_base=0x0).build().bytes()), "unusual_image_base").detail
    kernel = _score(_clean(image_base=0x80000000).build().bytes())
    assert "kernel address space" in _get(kernel, "unusual_image_base").detail
    assert "unusual_image_base" not in _names(_score(_clean(image_base=0x80000000, subsystem=1).build().bytes()))


def test_header_sizes_are_checked_for_microsoft_images_only():
    built = _clean(rich=RICH_2019).build()
    built.u32(built.optional + 4, 0x90000)  # SizeOfCode
    built.u32(built.optional + 8, 0x90000)  # SizeOfInitializedData
    built.u32(built.optional + 20, 0x9000)  # BaseOfCode
    detail = _get(_score(built.bytes()), "header_sizes_inconsistent").detail
    assert "SizeOfCode" in detail and "SizeOfInitializedData" in detail and "BaseOfCode 0x9000" in detail
    plain = _clean().build()
    plain.u32(plain.optional + 4, 0x90000)
    assert "header_sizes_inconsistent" not in _names(_score(plain.bytes()))


def test_section_names_and_flags():
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".text", b"x", SCN_DATA)]).build().bytes()
    assert "'.text'" in _get(_score(data), "duplicate_section_names").detail
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".rsrc", b"x", SCN_CODE),
                            SectionSpec(b"CODE", b"x", SCN_DATA)]).build().bytes()
    detail = _get(_score(data), "section_flags_unusual").detail
    assert "#1 .rsrc is executable" in detail and "#2 CODE is writable" in detail
    rwx = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16, SCN_RWX)]).build().bytes()
    assert "section_flags_unusual" not in _names(_score(rwx))  # wx_section covers it


# -- data directories --------------------------------------------------------

def test_directory_checks():
    found = _score(_clean(directories={0: (0x1000, 0), 5: (0, 12), 7: (0x1000, 8), 15: (0x10, 0x10)}).build().bytes())
    names = _names(found)
    assert names.count("directory_size_mismatch") == 2
    reserved = [item for item in found if item.name == "reserved_directory_used"]
    assert {item.severity for item in reserved} == {"low", "medium"}
    found = _score(_clean(directories={2: (0x1000, 0x100000)}).build().bytes())
    assert "directory_outside_image" in _names(found)
    data = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".bss", b"", SCN_DATA, raw_size=0,
                                                                           virtual_size=0x1000)],
                  directories={2: (0x2000, 0x10)})
    assert "directory_not_in_file" in _names(_score(data.build().bytes()))
    assert "directory_in_headers" in _names(_score(_clean(directories={6: (0x100, 28)}).build().bytes()))
    found = _score(_clean(directories={3: (0x1000, 0x20), 6: (0x1010, 28)}).build().bytes())
    assert "exception and debug directories overlap" in _get(found, "directories_overlap").detail


def test_imports_in_packer_sections():
    built = _clean(sections=[SectionSpec(b".text", b"\xc3" * 0x80)]).build()
    rva, size = struct.unpack_from("<II", built.data, built.directory(1))
    stub = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".stub", b"\x00" * 0x200, SCN_RWX)],
                  directories={1: (0x2000, size)}).build()
    found = _score(stub.bytes())
    assert _get(found, "imports_in_packer_section").severity == "medium"
    odd = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b"stub", b"\x00" * 0x200, SCN_CODE)],
                 directories={1: (0x2000, size)}).build()
    assert _get(_score(odd.bytes()), "imports_in_packer_section").severity == "low"
    merged = _clean(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".text2", b"", SCN_DATA)])
    assert "imports_in_packer_section" not in _names(_score(merged.build().bytes()))
    assert rva  # the reference image had an import directory


# -- entry point jumps ---------------------------------------------------------

def test_entry_jumps_to_another_section():
    jump = b"\xe9" + struct.pack("<i", 0x2000 - 0x1005)
    data = _clean(sections=[SectionSpec(b".text", jump + b"\xcc" * 8), SectionSpec(b".stub", b"\x60" * 16, SCN_RWX)])
    detail = _get(_score(data.build().bytes()), "entry_jumps_to_other_section").detail
    assert "jumps to RVA 0x2000 in #1 .stub (jmp rel32 to RVA 0x2000)" in detail
    local = _clean(sections=[SectionSpec(b".text", b"\xeb\x00" + b"\xc3" * 8)]).build().bytes()
    assert "entry_jumps_to_other_section" not in _names(_score(local))


# -- checksums, timestamps -----------------------------------------------------

def test_drivers_need_a_checksum():
    assert _get(_score(_clean(subsystem=1, checksum=None).build().bytes()), "checksum_missing_driver").severity == "medium"
    assert "checksum_missing_driver" not in _names(_score(_clean(checksum=None).build().bytes()))


def test_timestamps_older_than_the_toolchain():
    data = _clean(rich=RICH_2019, timestamp=0x43000000).build().bytes()  # 2005, but linker 14.29 (2021)
    detail = _get(_score(data), "timestamp_predates_toolchain").detail
    assert "older than linker version 14.29, released 2021-05-01" in detail
    assert "timestamp_predates_toolchain" not in _names(_score(_clean(rich=RICH_2019).build().bytes()))
    # only images with a Rich header (written by Microsoft's linker) are dated
    no_rich = _clean(timestamp=0x43000000).build().bytes()
    assert "timestamp_predates_toolchain" not in _names(_score(no_rich))
    unknown = _clean(rich=[(0x105, 30133, 3)], timestamp=0x43000000, linker=(48, 0)).build().bytes()
    assert "timestamp_predates_toolchain" not in _names(_score(unknown))


def test_export_and_resource_timestamps():
    data = _clean(dll=True, exports=["Run"], export_timestamp=0x50000000).build().bytes()
    assert "0x50000000" in _get(_score(data), "export_timestamp_mismatch").detail
    near = _clean(dll=True, exports=["Run"], export_timestamp=PEBuilder().timestamp + 300).build().bytes()
    assert "export_timestamp_mismatch" not in _names(_score(near))
    data = _clean(resources=[(10, 1, 1033, b"x")], resource_timestamp=0x50000000).build().bytes()
    assert "resource_timestamp_mismatch" in _names(_score(data))
    dos_date = _clean(resources=[(10, 1, 1033, b"x")], resource_timestamp=0x1234).build().bytes()
    assert "resource_timestamp_mismatch" not in _names(_score(dos_date))


# -- imports ---------------------------------------------------------------------

def test_delay_imports_count_for_the_import_heuristics():
    noise = make_noise(242, 0x2000)
    sections = [SectionSpec(b".text", b"\xc3" * 64), SectionSpec(b".packed", noise, SCN_CODE)]
    packed = _clean(imports=[("KERNEL32.dll", ["ExitProcess"])], sections=sections).build().bytes()
    assert "few_imports_high_entropy" in _names(_score(packed))
    many = [("USER32.dll", [f"Function{index}" for index in range(12)])]
    delayed = _clean(imports=[("KERNEL32.dll", ["ExitProcess"])], delay_imports=many, sections=sections).build()
    found = _score(delayed.bytes())
    assert "few_imports_high_entropy" not in _names(found)
    only_delayed = _clean(imports=[], delay_imports=[("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress"])]).build()
    found = _score(only_delayed.bytes())
    assert "no_imports" not in _names(found)
    assert "(2 delay-loaded)" in _get(found, "dynamic_import_resolution").detail


def test_resource_sections_do_not_count_as_packed_code():
    noise = make_noise(257, 0x2000)
    data = _clean(imports=[("KERNEL32.dll", ["ExitProcess"])], resources=[(10, 1, 1033, noise)]).build().bytes()
    found = _score(data)
    assert "few_imports_high_entropy" not in _names(found)
    assert "high_entropy_resource" in _names(found)


# -- overlay and certificates -----------------------------------------------------

def test_overlay_types_and_embedded_images():
    found = _score(_clean(overlay=PEBuilder().build().bytes()).build().bytes())
    assert "PE image" in _get(found, "overlay").detail
    assert _get(found, "overlay_contains_pe").severity == "high"
    zipped = _score(_clean(overlay=b"PK\x03\x04" + make_noise(270, 64)).build().bytes())
    assert "ZIP archive" in _get(zipped, "overlay").detail and "overlay_contains_pe" not in _names(zipped)
    debug = _score(_clean(overlay=b"NB09" + b"\x00" * 64).build().bytes())
    assert "overlay" not in _names(debug)  # CodeView debug information
    td32 = _score(_clean(overlay=b"FB09" + b"\x00" * 64).build().bytes())
    assert "overlay" in _names(td32)  # Borland TD32 debug information is not recognised (no public source)


def test_debug_data_after_the_sections_is_not_overlay():
    built = _clean(pdb_path="x.pdb", overlay=b"NB10" + b"\x00" * 60).build()
    entry = built.raw_of["debug"]
    start = built.rva_of["overlay"]
    built.u32(entry + 24, start).u32(entry + 16, 64)  # PointerToRawData and SizeOfData of the CodeView entry
    assert "overlay" not in _names(_score(built.bytes()))


def test_certificate_checks():
    assert _score(_clean(certificate=win_certificate(64)).build().bytes()) == []
    found = _score(_clean(certificate=win_certificate(64, extra=b"PAYLOAD!" * 8)).build().bytes())
    assert "CVE-2013-3900" in _get(found, "certificate_padding_data").detail
    found = _score(_clean(certificate=win_certificate(64) + b"\x00" * 8 + b"slack!!!").build().bytes())
    assert "follow the last certificate entry" in _get(found, "certificate_padding_data").detail
    found = _score(_clean(certificate=win_certificate(32) + win_certificate(32)).build().bytes())
    assert "multiple_certificates" in _names(found)
    found = _score(_clean(certificate=win_certificate(32, kind=1)).build().bytes())
    assert "no PKCS#7" in _get(found, "certificate_malformed").detail
    built = _clean(certificate=win_certificate(32)).build()
    data = built.bytes() + b"appended after the signature"
    assert "certificate_not_at_end" in _names(_score(data))
    offset, size = struct.unpack_from("<II", built.data, built.directory(4))
    built.u32(built.directory(4), built.section_raw[0])
    assert "lies in section #0 .text" in _get(_score(built.bytes()), "certificate_in_section").detail
    built.u32(built.directory(4), offset + 1)
    assert "not 8-byte aligned" in _get(_score(built.bytes()), "certificate_malformed").detail


def test_cert_alignment_padding_is_not_overlay():
    built = _clean(certificate=win_certificate(32)).build()
    assert "overlay" not in _names(_score(built.bytes()))


def test_overlay_entropy_is_that_of_the_joined_unexplained_pieces():
    from pe_triage.core.anomalies import overlay_breakdown
    from pe_triage.core.entropy import region_entropy

    strings = struct.pack("<I", 8) + b"abcd"
    for seed in range(8):
        rng = random.Random(seed)
        overlay = make_noise(9000 + seed, rng.randint(1, 3000)) + bytes(rng.randint(0, 600))
        after = make_noise(9100 + seed, rng.randint(1, 2000))
        built = _clean(symbol_table=(1, b"\x00" * 18 + strings), overlay=overlay,
                       certificate=win_certificate(32)).build()
        data = built.bytes() + after  # data after the certificate: the overlay is split into two pieces
        pieces = overlay_breakdown(parse_pe(data), data).pieces
        assert len(pieces) == 2
        joined = b"".join(data[low:high] for low, high in pieces)
        detail = _get(_score(data), "overlay").detail
        assert f"(entropy {region_entropy(joined, 0, len(joined)):.2f}" in detail, seed
        assert "besides the certificate table and the COFF symbol table" in detail


def test_overlay_entropy_copies_no_large_buffers(monkeypatch):
    from pe_triage.core.reader import ByteReader

    overlay = bytes(range(256)) * (3 * 4096)  # 3 MiB
    data = _clean(overlay=overlay, certificate=win_certificate(32)).build().bytes() + b"tail" * 4
    pe = parse_pe(data)
    sizes = []
    real = ByteReader.read_upto

    def spy(self, offset, size):
        sizes.append(size)
        return real(self, offset, size)

    monkeypatch.setattr(ByteReader, "read_upto", spy)
    found = score_anomalies(pe, data, now=NOW)
    assert "(entropy 8.00" in _get(found, "overlay").detail
    assert max(sizes, default=0) <= 1 << 20  # the pieces are counted in place, never joined


# -- TLS -------------------------------------------------------------------------

def test_tls_directory_fields():
    built = _clean(tls_callbacks=[0x1000]).build()
    raw = built.raw_of["tls"]
    base = built.image_base
    built.u32(raw + 0, base + 0x9000).u32(raw + 4, base + 0x8000)  # start after end
    built.u32(raw + 8, base + 0x1000)  # AddressOfIndex in read-only .text
    detail = _get(_score(built.bytes()), "tls_directory_invalid").detail
    assert "after EndAddressOfRawData" in detail and "read-only section #0 .text" in detail
    built.u32(raw + 0, 0x10).u32(raw + 8, 0x20)
    detail = _get(_score(built.bytes()), "tls_directory_invalid").detail
    assert "StartAddressOfRawData 0x10 lies outside the image" in detail
    assert "AddressOfIndex 0x20 lies outside the image" in detail


def test_tls_callback_placement():
    found = _score(_clean(tls_callbacks=[0x1000]).build().bytes())
    assert _get(found, "tls_callbacks_writable").severity == "info"  # .tls is where GNU linkers put it
    assert _get(found, "tls_callback_is_entry").severity == "low"
    built = _clean(sections=[SectionSpec(b".text", b"\xc3" * 32), SectionSpec(b".hook", b"\x00" * 64, SCN_DATA)],
                   tls_callbacks=[0x1004], tls_callbacks_va=0x400000 + 0x2000).build()
    built.u32(built.section_raw[1], 0x400000 + 0x1004)
    found = _score(built.bytes())
    assert _get(found, "tls_callbacks_writable").severity == "low"
    assert "tls_callback_is_entry" not in _names(found)


# -- Rich header -------------------------------------------------------------------

def test_rich_header_consistency():
    for linker in ((2, 25), (3, 0)):
        found = _score(_clean(rich=[(0x105, 30133, 3)], linker=linker, timestamp=0x65000000).build().bytes())
        assert "as GNU ld or the Go linker write it" in _get(found, "rich_linker_mismatch").detail
    assert "rich_linker_mismatch" not in _names(_score(_clean(rich=[(0x105, 30133, 3)]).build().bytes()))
    # Rich product ids are not interpreted (no public table), so their linker versions are not compared
    assert "rich_linker_mismatch" not in _names(_score(_clean(rich=RICH_2019, linker=(14, 16)).build().bytes()))


def test_rich_padding_and_stripped_headers():
    built = _clean(rich=RICH_2019).build()
    data = bytearray(built.data)
    data[0x84:0x88] = b"\x01\x02\x03\x04"  # first padding DWORD after DanS
    assert _get(_score(bytes(data)), "rich_padding_invalid").severity == "medium"
    stripped = _clean(imports=[("VCRUNTIME140.dll", ["memset"])] + IMPORTS).build().bytes()
    assert _get(_score(stripped), "rich_header_stripped").severity == "low"
    lld = _clean(imports=[("VCRUNTIME140.dll", ["memset"])] + IMPORTS, linker=(14, 0)).build().bytes()
    assert "rich_header_stripped" not in _names(_score(lld))


# -- CLR --------------------------------------------------------------------------

def test_a_fake_clr_directory_does_not_hide_packing():
    noise = make_noise(363, 0x2000)
    sections = [SectionSpec(b".text", noise, SCN_CODE)]
    imports = [("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress"])]
    plain = _score(_clean(sections=sections, imports=imports).build().bytes())
    faked = _clean(sections=sections, imports=imports, directories={14: (0x1000, 0x48)}).build().bytes()
    found = _score(faked)
    assert {"few_imports_high_entropy", "dynamic_import_resolution"} <= set(_names(found))
    assert _get(found, "clr_header_invalid").severity == "high"
    assert anomaly_score(found) > anomaly_score(plain)
    assert not parse_pe(faked).is_dotnet


def test_clr_metadata_notes_and_native_entry_points():
    from pe_builder import default_clr_streams

    data = _clean(clr=True, imports=[("mscoree.dll", ["_CorExeMain"])],
                  clr_streams=default_clr_streams() + [("#Junk", b"\x00")], clr_flags=0x10).build().bytes()
    found = _score(data)
    assert "#Junk" in _get(found, "clr_metadata_unusual").detail
    assert _get(found, "clr_native_entry_point").severity == "info"


# -- exports ------------------------------------------------------------------------

def test_export_checks():
    assert _get(_score(_clean(dll=True).build().bytes()), "dll_without_exports").severity == "low"
    resource_only = _clean(dll=True, imports=[], entry_rva=0, sections=[SectionSpec(b".rsrc", b"r", SCN_RDATA)])
    assert "dll_without_exports" not in _names(_score(resource_only.build().bytes()))
    found = _score(_clean(dll=True, exports=[("Headers", 0x10)]).build().bytes())
    assert "Headers" in _get(found, "export_outside_image").detail
    found = _score(_clean(dll=True, exports=[("Data", 0x2010)]).build().bytes())  # .idata
    assert _get(found, "export_outside_code").severity == "low"
    found = _score(_clean(dll=True, exports=[("A", "KERNEL32.Sleep"), ("B", "KERNEL32.Beep")]).build().bytes())
    assert "KERNEL32.Sleep" in _get(found, "proxy_dll").detail
    found = _score(_clean(dll=True, exports=["Run", ("B", "KERNEL32.Beep")]).build().bytes())
    assert _get(found, "forwarded_exports").severity == "info"
    data = _clean(dll=True, exports=["Run"], export_name="other.dll").build().bytes()
    assert "'other.dll'" in _get(_score(data, file_name="sample.dll"), "export_name_mismatch").detail
    assert "export_name_mismatch" not in _names(_score(data, file_name="OTHER.DLL"))
    built = _clean(dll=True, exports=["Run"]).build()
    built.u32(built.raw_of["edata"] + 20, 0x20000)
    assert "export_table_malformed" in _names(_score(built.bytes()))


def test_export_name_mismatch_names_only_the_file_on_every_os():
    data = _clean(dll=True, exports=["Run"], export_name="real.dll").build().bytes()
    for path in ("C:\\dir\\other.dll", "/srv/samples/other.dll", "other.dll"):
        detail = _get(_score(data, file_name=path), "export_name_mismatch").detail
        assert detail.endswith("the file is 'other.dll'"), path


# -- resources --------------------------------------------------------------------------

def test_resource_checks():
    embedded = PEBuilder().build().bytes()
    found = _score(_clean(resources=[(10, 101, 1033, embedded)]).build().bytes())
    assert "RCDATA/101/1033" in _get(found, "embedded_pe_in_resource").detail
    noise = make_noise(413, 8192)
    found = _score(_clean(resources=[("BLOB", 1, 0, noise), (3, 1, 1033, noise)]).build().bytes())
    detail = _get(found, "high_entropy_resource").detail
    assert detail.startswith("1 RCDATA or custom resource(s)") and "BLOB/1/0" in detail
    version = version_info_blob([("OriginalFilename", "setup.exe")])
    data = _clean(resources=[(16, 1, 1033, version), (24, 1, 1033, manifest_blob())]).build().bytes()
    found = _score(data, file_name="invoice.pdf.exe")
    assert "'setup.exe'" in _get(found, "original_filename_mismatch").detail
    assert "requireAdministrator" in _get(found, "manifest_requires_admin").detail
    assert "original_filename_mismatch" not in _names(_score(data, file_name="Setup.EXE"))
    hashed = "0123456789abcdef0123456789abcdef.exe"
    assert "original_filename_mismatch" not in _names(_score(data, file_name=hashed))
    asinvoker = _clean(resources=[(24, 1, 1033, manifest_blob("asInvoker"))]).build().bytes()
    assert "manifest_requires_admin" not in _names(_score(asinvoker))


def test_resource_tree_problems():
    built = _clean(resources=[(10, 1, 1033, b"x")]).build()
    built.u32(built.raw_of["rsrc"] + 16 + 4, 0x80000000)
    assert _get(_score(built.bytes()), "resource_loop").severity == "high"
    found = _score(_clean(directories={2: (0x7FFF0000, 0x10)}).build().bytes())
    assert "resource_tree_malformed" in _names(found)


# -- DllCharacteristics, relocations, load configuration ---------------------------------

def test_relocation_checks():
    found = _score(_clean(relocations=False).build().bytes())
    assert _get(found, "aslr_without_relocations").severity == "low"
    found = _score(_clean(relocations=False, dll=True, exports=["Run"]).build().bytes())
    assert _get(found, "aslr_without_relocations").severity == "medium"
    stripped = _clean(characteristics=0x0103).build().bytes()
    assert "RELOCS_STRIPPED" in _get(_score(stripped), "aslr_without_relocations").detail
    data = _clean(relocations=False, dll=True, exports=["Run"], dll_characteristics=0x8100).build().bytes()
    assert "dll_without_relocations" in _names(_score(data))


def test_mitigation_checks():
    data = _clean(rich=RICH_2019, dll_characteristics=0x8000).build().bytes()
    detail = _get(_score(data), "mitigations_disabled").detail
    assert "DYNAMIC_BASE and NX_COMPAT not set" in detail
    assert "mitigations_disabled" not in _names(_score(_clean(dll_characteristics=0x8000, relocations=True).build().bytes()))
    found = _score(_clean(dll_characteristics=0x81E0).build().bytes())
    assert _get(found, "force_integrity_unsigned").severity == "info"
    assert "force_integrity_unsigned" not in _names(_score(_clean(dll_characteristics=0x81E0,
                                                                 certificate=win_certificate(32)).build().bytes()))


def test_load_configuration_checks():
    found = _score(_clean(dll_characteristics=0xC160, load_config=dict(guard_flags=0)).build().bytes())
    assert "guard_cf_inconsistent" in _names(found)
    good = _score(_clean(dll_characteristics=0xC160, load_config=dict(guard_flags=0x10500)).build().bytes())
    assert "guard_cf_inconsistent" not in _names(good)
    assert "guard_cf_inconsistent" not in _names(_score(_clean(dll_characteristics=0xC160).build().bytes()))
    found = _score(_clean(dll_characteristics=0x8560, load_config=dict(se_handler_count=2)).build().bytes())
    assert "2 SafeSEH handler(s)" in _get(found, "no_seh_with_handlers").detail
    found = _score(_clean(load_config=dict(size=0x5C, directory_size=0x48)).build().bytes())
    assert "load_config_size_mismatch" in _names(found)
    xp = _score(_clean(load_config=dict(size=0x5C, directory_size=0x40)).build().bytes())
    assert "load_config_size_mismatch" not in _names(xp)
    found = _score(_clean(load_config=dict(security_cookie=0x10)).build().bytes())
    assert "security_cookie_outside_image" in _names(found)
    found = _score(_clean(load_config=dict(size=4)).build().bytes())
    assert _get(found, "load_config_invalid").severity == "medium"


# -- UPX ------------------------------------------------------------------------------------

def test_upx_pack_header_is_not_checked():
    # the UPX! pack header is not decoded or verified here (UPX Unpacker does that), so no upx anomaly is raised
    data = _clean(sections=[SectionSpec(b"UPX0", b"", SCN_RWX, virtual_size=0x4000, raw_size=0),
                            SectionSpec(b"UPX1", b"\xc3" + b"\x90" * 32, SCN_RWX)], entry=(1, 0)).build().bytes()
    assert not any(name.startswith("upx") for name in _names(_score(data)))


def test_section_entropies_of():
    built = _clean(sections=[SectionSpec(b".text", bytes(range(256)) * 2)]).build()
    values, whole = section_entropies_of(parse_pe(built.bytes()), built.bytes())
    assert values[0] == pytest.approx(8.0) and 0 < whole < 8
