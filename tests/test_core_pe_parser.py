from __future__ import annotations

import struct

import pytest

from pe_builder import SCN_BSS, SCN_CODE, SCN_DATA, SCN_RDATA, PEBuilder, SectionSpec, simple_pe
from pe_triage.core import pe_parser
from pe_triage.core.errors import ParseError
from pe_triage.core.pe_parser import (
    DIR_COM_DESCRIPTOR,
    DIR_IMPORT,
    DIR_SECURITY,
    DIR_TLS,
    MACHINE_NAMES,
    DataDirectory,
    Section,
    machine_name,
    parse_pe,
    subsystem_name,
)

IMPORTS = [("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress", 7]), ("USER32.dll", ["MessageBoxW"])]


@pytest.mark.parametrize("plus", [False, True])
def test_round_trip_of_builder_fields(plus):
    builder = PEBuilder(
        pe32_plus=plus, timestamp=0x12345678, linker=(14, 29), subsystem=2, dll_characteristics=0x8140,
        imports=IMPORTS, pdb_path=r"C:\src\demo.pdb", entry=(0, 0x10),
        sections=[SectionSpec(b".text", bytes(range(64)) * 4), SectionSpec(b".data", b"\x01" * 100, SCN_DATA)],
    )
    built = builder.build()
    info = parse_pe(built.bytes())
    header = info.optional_header
    assert info.file_size == len(built.data)
    assert info.e_lfanew == built.e_lfanew
    assert info.is_pe32_plus is plus
    assert info.pointer_size == (8 if plus else 4)
    assert info.file_header.machine == (0x8664 if plus else 0x14C)
    assert info.machine_name == ("x64" if plus else "x86")
    assert info.timestamp == 0x12345678
    assert header.linker_version == "14.29"
    assert header.major_linker_version == 14 and header.minor_linker_version == 29
    assert header.subsystem == 2 and info.subsystem_name == "Windows GUI"
    assert header.dll_characteristics == 0x8140
    assert header.image_base == built.image_base == info.image_base
    assert header.section_alignment == 0x1000 and header.file_alignment == 0x200
    assert header.base_of_data == 0 if plus else True
    assert header.number_of_rva_and_sizes == 16
    assert len(info.data_directories) == 16
    assert info.entry_point == built.entry_rva == built.section_rvas[0] + 0x10
    assert info.entry_bytes == (bytes(range(64)) * 4)[0x10:0x10 + pe_parser.ENTRY_BYTES]
    assert [s.name for s in info.sections] == [".text", ".data", ".idata", ".debug"]
    assert [s.virtual_address for s in info.sections] == built.section_rvas
    assert [s.pointer_to_raw_data for s in info.sections] == built.section_raw
    assert info.sections[0].flags == "R-X" and info.sections[1].flags == "RW-"
    assert info.sections[0].contains_code and info.sections[0].executable and info.sections[0].readable
    assert not info.sections[1].executable and info.sections[1].writable
    assert info.entry_section is info.sections[0]
    assert [(dll.name, [(f.name, f.ordinal) for f in dll.functions]) for dll in info.imports] == [
        ("KERNEL32.dll", [("LoadLibraryA", None), ("GetProcAddress", None), (None, 7)]),
        ("USER32.dll", [("MessageBoxW", None)]),
    ]
    assert info.imports[0].functions[0].hint == 0 and not info.imports[0].functions[0].by_ordinal
    assert info.imports[0].functions[2].by_ordinal
    assert info.import_count == 4
    assert info.import_tuples() == [
        ("KERNEL32.dll", "LoadLibraryA"), ("KERNEL32.dll", "GetProcAddress"), ("KERNEL32.dll", 7),
        ("USER32.dll", "MessageBoxW"),
    ]
    assert [f.name for f in info.imports_from("kernel32.DLL")] == ["LoadLibraryA", "GetProcAddress", None]
    assert info.imports_from("absent.dll") == ()
    assert info.pdb_path == r"C:\src\demo.pdb"
    assert [entry.type for entry in info.debug_entries] == [pe_parser.DEBUG_TYPE_CODEVIEW]
    assert not info.is_reproducible_build
    assert info.overlay_offset is None and info.overlay_size == 0
    assert info.certificate is None
    assert info.symbol_table is None
    assert info.warnings == ()
    assert not info.is_dll and not info.is_dotnet


def test_parsing_is_deterministic_and_hashable():
    data = simple_pe(imports=IMPORTS, tls_callbacks=[0x1000])
    first, second = parse_pe(data), parse_pe(bytearray(data))
    assert first == second
    assert hash(first) == hash(second)
    assert parse_pe(memoryview(data)) == first


def test_dll_dotnet_and_reproducible_flags():
    info = parse_pe(simple_pe(dll=True, clr=True, repro=True))
    assert info.is_dll
    assert info.is_dotnet
    assert info.directory(DIR_COM_DESCRIPTOR).present
    assert info.is_reproducible_build
    assert info.pdb_path == ""


def test_overlay_certificate_and_symbol_table():
    built = PEBuilder(symbol_table=(2, b"\x00" * 36 + struct.pack("<I", 4)), overlay=b"X" * 100,
                      certificate=b"C" * 24).build()
    info = parse_pe(built.bytes())
    image_end = built.section_raw[-1] + 0x200
    assert info.overlay_offset == image_end
    assert info.overlay_size == len(built.data) - image_end
    assert info.symbol_table == (image_end, 40)
    assert info.file_header.pointer_to_symbol_table == image_end
    offset, size = info.certificate
    assert size == 24 and bytes(built.data[offset:offset + size]) == b"C" * 24
    assert info.directory(DIR_SECURITY).name == "security"


def test_symbol_table_without_string_table_and_out_of_file():
    built = PEBuilder(symbol_table=(1, b"\x00" * 18)).build()
    assert parse_pe(built.bytes()).symbol_table == (built.section_raw[-1] + 0x200, 18)
    built.u32(built.coff + 8, len(built.data) + 10)
    assert parse_pe(built.bytes()).symbol_table is None


def test_machine_and_subsystem_names():
    assert machine_name(0xAA64) == "ARM64"
    assert machine_name(0x1234) == "unknown (0x1234)"
    assert subsystem_name(1) == "native"
    assert subsystem_name(99) == "unknown (99)"
    assert all(isinstance(name, str) for name in MACHINE_NAMES.values())
    with pytest.raises(TypeError):
        MACHINE_NAMES[1] = "x"  # type: ignore[index]


def test_directory_helpers():
    assert DataDirectory(9, 0x1000, 24).name == "tls"
    assert DataDirectory(99, 0, 0).name == "directory99"
    assert not DataDirectory(1, 0, 10).present
    info = parse_pe(simple_pe(number_of_rva_and_sizes=2))
    assert len(info.data_directories) == 2
    assert info.directory(DIR_TLS) == DataDirectory(DIR_TLS, 0, 0)
    assert info.directory(-1) == DataDirectory(-1, 0, 0)


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda b: b[:63], "smaller than a DOS header"),
        (lambda b: b"ZM" + b[2:], "missing MZ"),
        (lambda b: b[:0x3C] + struct.pack("<I", len(b) - 10) + b[0x40:], "outside the file"),
        (lambda b: b[:0x3C] + struct.pack("<I", 0xFFFFFFF0) + b[0x40:], "outside the file"),
    ],
)
def test_fatal_header_errors(mutate, message):
    with pytest.raises(ParseError, match=message):
        parse_pe(mutate(simple_pe()))


def test_missing_pe_signature_and_optional_header():
    built = PEBuilder().build()
    data = bytearray(built.data)
    data[built.e_lfanew:built.e_lfanew + 4] = b"PE\x00\x01"
    with pytest.raises(ParseError, match="missing PE signature"):
        parse_pe(bytes(data))
    with pytest.raises(ParseError, match="no optional header"):
        parse_pe(PEBuilder().build().u16(built.coff + 16, 0).bytes())
    with pytest.raises(ParseError, match="no optional header"):
        parse_pe(built.bytes()[:built.coff + 20])
    with pytest.raises(ParseError, match="unsupported optional header magic 0x0107"):
        parse_pe(PEBuilder().build().u16(built.optional, 0x107).bytes())


def test_truncated_optional_header_reads_zeros():
    built = PEBuilder().build()
    info = parse_pe(built.bytes()[:built.optional + 40])
    assert any("optional header is cut off" in warning for warning in info.warnings)
    assert info.optional_header.size_of_image == 0
    assert info.sections == ()
    assert info.data_directories == ()


def test_directory_count_and_optional_header_size_warnings():
    built = PEBuilder().build()
    info = parse_pe(built.u32(built.optional + 92, 40).bytes())
    assert any("NumberOfRvaAndSizes is 40" in warning for warning in info.warnings)
    assert len(info.data_directories) == 16
    built = PEBuilder().build()
    info = parse_pe(built.u16(built.coff + 16, 100).bytes())
    assert any("SizeOfOptionalHeader (100)" in warning for warning in info.warnings)


def test_truncated_directories_and_section_table():
    built = PEBuilder().build()
    info = parse_pe(built.bytes()[:built.directories + 20])
    assert len(info.data_directories) == 2
    assert any("data directories are cut off" in warning for warning in info.warnings)
    built = PEBuilder(sections=[SectionSpec(b".a"), SectionSpec(b".b")]).build()
    info = parse_pe(built.bytes()[:built.section_table + 60])
    assert [s.name for s in info.sections] == [".a"]
    assert any("section table is cut off" in warning for warning in info.warnings)


def test_section_count_cap(monkeypatch):
    monkeypatch.setattr(pe_parser, "MAX_SECTIONS", 3)
    built = PEBuilder(sections=[SectionSpec(b".s%d" % index) for index in range(5)]).build()
    info = parse_pe(built.bytes())
    assert len(info.sections) == 3
    assert any("5 sections declared" in warning for warning in info.warnings)


def test_long_section_names_from_the_string_table():
    strings = b"\x00" * 4 + b".debug_info\x00.debug_line\x00"
    strings = struct.pack("<I", len(strings)) + strings[4:]
    builder = PEBuilder(
        sections=[SectionSpec(b".text"), SectionSpec(b"/4", b"x", SCN_RDATA), SectionSpec(b"/16", b"y", SCN_RDATA),
                  SectionSpec(b"/999", b"z", SCN_RDATA), SectionSpec(b"/x", b"w", SCN_RDATA)],
        symbol_table=(0, strings),
    )
    info = parse_pe(builder.build().bytes())
    assert [s.name for s in info.sections] == [".text", ".debug_info", ".debug_line", "/999", "/x"]
    assert [s.short_name for s in info.sections[1:3]] == ["/4", "/16"]
    without_table = parse_pe(PEBuilder(sections=[SectionSpec(b"/4")]).build().bytes())
    assert without_table.sections[0].name == "/4"


def test_section_helpers():
    section = Section(0, "x", b"x\x00\x00\x00\x00\x00\x00\x00", 0x100, 0x1000, 0x200, 0x400, SCN_DATA)
    assert section.short_name == "x"
    assert section.raw_range(0x500) == (0x400, 0x500)
    assert section.raw_range(0x300) == (0x300, 0x300)
    assert section.raw_range(0x1000) == (0x400, 0x600)


def test_rva_translation_rules():
    built = PEBuilder(sections=[
        SectionSpec(b".text", b"\xcc" * 0x80),
        SectionSpec(b".bss", b"", SCN_BSS, virtual_size=0x2000, raw_size=0),
        SectionSpec(b".data", b"D" * 0x10, SCN_DATA, raw_pointer=0x601),
    ]).build()
    info = parse_pe(built.bytes())
    text, bss, data = info.sections
    assert info.rva_to_offset(0) == 0
    assert info.rva_to_offset(0x3F) == 0x3F
    assert info.rva_to_offset(text.virtual_address + 5) == text.pointer_to_raw_data + 5
    assert info.rva_to_offset(text.virtual_address + 0x1FF) == text.pointer_to_raw_data + 0x1FF
    assert info.rva_to_offset(text.virtual_address + 0x200) is None  # past the raw data
    assert info.rva_to_offset(bss.virtual_address + 4) is None  # zero-filled
    assert info.section_for_rva(bss.virtual_address + 4) is bss
    # raw pointers are rounded down to 512 bytes, as the loader and pefile do
    assert info.rva_to_offset(data.virtual_address) == 0x600
    assert info.rva_to_offset(0x900000) is None
    assert info.rva_to_offset(-1) is None
    assert info.section_for_rva(-5) is None
    assert info.section_for_rva(0x10) is None


def test_low_alignment_images_map_one_to_one():
    built = PEBuilder(section_alignment=0x200, file_alignment=0x200,
                      sections=[SectionSpec(b".text", b"\x90" * 0x100, virtual_address=0x400, raw_pointer=0x400)]).build()
    info = parse_pe(built.bytes())
    assert info.rva_to_offset(0x410) == 0x410


def test_overlapping_sections_first_in_table_wins():
    built = PEBuilder(sections=[
        SectionSpec(b".a", b"A" * 0x200, virtual_address=0x1000, virtual_size=0x3000),
        SectionSpec(b".b", b"B" * 0x200, virtual_address=0x2000),
    ]).build()
    info = parse_pe(built.bytes())
    # .a would extend over .b, but its extent is cut at the next section's start
    assert info.section_for_rva(0x2000).name == ".b"
    assert info.section_for_rva(0x1100).name == ".a"
    built = PEBuilder(sections=[
        SectionSpec(b".b", b"B" * 0x200, virtual_address=0x2000),
        SectionSpec(b".a", b"A" * 0x200, virtual_address=0x1000, virtual_size=0x3000),
    ]).build()
    info = parse_pe(built.bytes())
    assert info.section_for_rva(0x2010).name == ".b"
    assert info.section_for_rva(0x3010).name == ".a"


def test_truncated_raw_data_uses_virtual_size_for_the_extent():
    built = PEBuilder(sections=[SectionSpec(b".text", b"\x90" * 0x400, virtual_size=0x100)]).build()
    info = parse_pe(built.bytes()[:built.section_raw[0] + 0x10])
    assert info.section_for_rva(0x1000 + 0x80).name == ".text"
    assert info.section_for_rva(0x1000 + 0x180) is None
    assert info.rva_to_offset(0x1000 + 0x20) is None  # beyond the end of the file


def test_imports_from_the_iat_when_the_lookup_table_is_missing():
    info = parse_pe(simple_pe(imports=IMPORTS, import_ilt=False))
    assert [f.name for f in info.imports[0].functions] == ["LoadLibraryA", "GetProcAddress", None]


def _import_image(**options):
    return PEBuilder(imports=IMPORTS, **options).build()


def test_damaged_import_descriptors_are_skipped():
    built = _import_image()
    idata = built.raw_of["idata"]
    built.u32(idata + 12, 0x7FFF0000)  # first DLL name RVA points nowhere
    info = parse_pe(built.bytes())
    assert [dll.name for dll in info.imports] == ["USER32.dll"]
    assert any("DLL name at RVA 0x7fff0000" in warning for warning in info.warnings)


def test_empty_and_unreadable_thunk_tables():
    built = _import_image()
    idata = built.raw_of["idata"]
    built.u32(idata + 0, 0x7FFF0000).u32(idata + 16, 0x7FFF0000)
    info = parse_pe(built.bytes())
    assert [dll.name for dll in info.imports] == ["USER32.dll"]
    assert any("is not backed by file data" in warning for warning in info.warnings)
    built = _import_image()
    rva = built.rva_of["idata"]
    raw = built.raw_of["idata"]
    ilt = struct.unpack_from("<I", built.data, raw)[0] - rva
    iat = struct.unpack_from("<I", built.data, raw + 16)[0] - rva
    built.u32(raw + ilt, 0).u32(raw + iat, 0)
    info = parse_pe(built.bytes())
    assert [dll.name for dll in info.imports] == ["USER32.dll"]
    assert any("no imported functions" in warning for warning in info.warnings)


def test_hint_name_entries_outside_the_file():
    built = _import_image()
    raw = built.raw_of["idata"]
    rva = built.rva_of["idata"]
    ilt = struct.unpack_from("<I", built.data, raw)[0] - rva
    built.u32(raw + ilt + 4, 0x7FFF0000)  # second KERNEL32 import
    iat = struct.unpack_from("<I", built.data, raw + 16)[0] - rva
    built.u32(raw + iat + 4, 0x7FFF0000)
    info = parse_pe(built.bytes())
    assert [f.name for f in info.imports[0].functions] == ["LoadLibraryA"]
    assert any("hint/name entry at RVA 0x7fff0000" in warning for warning in info.warnings)


def test_pe32_plus_thunk_with_high_bits_is_rejected():
    built = PEBuilder(pe32_plus=True, imports=[("A.dll", ["x", "y"])]).build()
    raw = built.raw_of["idata"]
    rva = built.rva_of["idata"]
    for table in (0, 16):
        start = struct.unpack_from("<I", built.data, raw + table)[0] - rva
        built.u64(raw + start + 8, 0x0000000100000000)
    info = parse_pe(built.bytes())
    assert [f.name for f in info.imports[0].functions] == ["x"]
    assert any("neither an ordinal nor an RVA" in warning for warning in info.warnings)


def test_long_import_names_are_cut(monkeypatch):
    monkeypatch.setattr(pe_parser, "MAX_NAME_LENGTH", 8)
    info = parse_pe(simple_pe(imports=[("averyveryverylong.dll", ["SomethingLonger"])]))
    assert info.imports[0].name == "averyver"
    assert info.imports[0].functions[0].name == "Somethin"
    assert sum("not terminated" in warning for warning in info.warnings) == 2


def test_import_limits(monkeypatch):
    monkeypatch.setattr(pe_parser, "MAX_IMPORTED_FUNCTIONS", 3)
    info = parse_pe(simple_pe(imports=IMPORTS))
    assert info.import_count == 3
    assert any("more than 3 imported functions" in warning for warning in info.warnings)
    monkeypatch.setattr(pe_parser, "MAX_IMPORTED_FUNCTIONS", 0x2000)
    monkeypatch.setattr(pe_parser, "MAX_IMPORT_DESCRIPTORS", 1)
    info = parse_pe(simple_pe(imports=IMPORTS))
    assert [dll.name for dll in info.imports] == ["KERNEL32.dll"]
    assert any("only the first 1 import descriptors are read" in warning for warning in info.warnings)


def test_too_many_damaged_descriptors_abandon_the_table(monkeypatch):
    monkeypatch.setattr(pe_parser, "MAX_IMPORT_FAILURES", 1)
    built = PEBuilder(imports=[("A.dll", ["a"]), ("B.dll", ["b"]), ("C.dll", ["c"])]).build()
    raw = built.raw_of["idata"]
    built.u32(raw + 12, 0x7FFF0000).u32(raw + 32, 0x7FFF0000)
    info = parse_pe(built.bytes())
    assert info.imports == ()
    assert any("too many damaged import descriptors" in warning for warning in info.warnings)


def test_import_directory_outside_the_file():
    built = PEBuilder(directories={DIR_IMPORT: (0x7FFF0000, 40)}).build()
    info = parse_pe(built.bytes())
    assert info.imports == ()
    assert any("import descriptor 0 at RVA 0x7fff0000" in warning for warning in info.warnings)


def test_debug_directory_variants(monkeypatch):
    built = PEBuilder(pdb_path="a.pdb", repro=True).build()
    info = parse_pe(built.bytes())
    assert [entry.type for entry in info.debug_entries] == [2, 16]
    assert info.pdb_path == "a.pdb"
    # PointerToRawData 0: the path is found through AddressOfRawData
    built.u32(built.raw_of["debug"] + 24, 0)
    assert parse_pe(built.bytes()).pdb_path == "a.pdb"
    # NB10 records
    built = PEBuilder(pdb_path="b.pdb").build()
    record = built.raw_of["debug"] + 28
    built.data[record:record + 4] = b"NB10"
    built.data[record + 16:record + 22] = b"c.pdb\x00"
    assert parse_pe(built.bytes()).pdb_path == "c.pdb"
    # unknown CodeView signature
    built.data[record:record + 4] = b"XXXX"
    assert parse_pe(built.bytes()).pdb_path == ""
    # record pointers outside the file
    built = PEBuilder(pdb_path="d.pdb").build()
    built.u32(built.raw_of["debug"] + 24, 0xFFFFFF00).u32(built.raw_of["debug"] + 20, 0x7FFF0000)
    assert parse_pe(built.bytes()).pdb_path == ""
    # path starting at the end of the file
    built = PEBuilder(pdb_path="").build()
    data = built.bytes()
    record = built.raw_of["debug"] + 28
    assert parse_pe(data[:record + 24]).pdb_path == ""
    monkeypatch.setattr(pe_parser, "MAX_DEBUG_ENTRIES", 1)
    info = parse_pe(PEBuilder(pdb_path="e.pdb", repro=True).build().bytes())
    assert len(info.debug_entries) == 1
    assert any("debug directory declares 2 entries" in warning for warning in info.warnings)


def test_debug_directory_outside_the_file():
    built = PEBuilder(directories={6: (0x7FFF0000, 28)}).build()
    info = parse_pe(built.bytes())
    assert info.debug_entries == ()
    assert any("debug directory entry 0" in warning for warning in info.warnings)


def test_entry_point_without_file_data_has_no_bytes():
    info = parse_pe(simple_pe(entry_rva=0x7FFF0000))
    assert info.entry_bytes == b""
    assert info.entry_section is None


def test_sections_beyond_the_end_of_the_file_do_not_hide_the_overlay():
    # as in pefile, a section whose raw data would run past the end of the file is ignored
    built = PEBuilder(sections=[SectionSpec(b".text", b"\x90" * 0x200),
                                SectionSpec(b".data", b"\x01" * 0x200, SCN_DATA, raw_size=0x10000)]).build()
    data = built.bytes()[:0x800]
    info = parse_pe(data)
    assert info.overlay_offset == built.section_raw[0] + 0x200 == built.section_raw[1]
    # data directory extents in the file count as part of the image, those past its end do not
    section = Section(0, ".a", b".a".ljust(8, b"\x00"), 0x100, 0x1000, 0x200, 0x200, SCN_DATA)
    assert pe_parser._overlay_offset([section], 0x200, 0x1000) == 0x400
    assert pe_parser._overlay_offset([section], 0x200, 0x1000, [(0x300, 0x300)]) == 0x600
    assert pe_parser._overlay_offset([section], 0x200, 0x1000, [(0x300, 0x3000)]) == 0x400
    assert pe_parser._overlay_offset([section], 0x200, 0x600, [(0x300, 0x300)]) is None


def test_warning_cap(monkeypatch):
    monkeypatch.setattr(pe_parser, "MAX_WARNINGS", 2)
    built = PEBuilder(sections=[SectionSpec(b".a")]).build()
    built.u32(built.optional + 92, 40)  # warning 1
    built.u16(built.coff + 16, 100)  # warning 2 (and the section table moves)
    built.u16(built.coff + 2, 200)  # warning 3+: the section table is cut off
    info = parse_pe(built.bytes())
    assert len(info.warnings) == 3
    assert info.warnings[-1].endswith("further warning(s) suppressed")


def test_section_data_characteristics_defaults():
    info = parse_pe(simple_pe(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b".rdata", b"r", SCN_RDATA)]))
    assert info.sections[1].flags == "R--"
    assert not info.sections[1].contains_code
    assert info.sections[0].characteristics == SCN_CODE


@pytest.mark.parametrize("plus, legacy", [(False, False), (True, False), (False, True)])  # VC6's VA form is 32-bit only
def test_delay_imports(plus, legacy):
    delayed = [("USER32.dll", ["MessageBoxW", 12]), ("SHELL32.dll", ["ShellExecuteW"])]
    info = parse_pe(PEBuilder(pe32_plus=plus, delay_imports=delayed, delay_legacy=legacy, imports=IMPORTS).build().bytes())
    assert [(dll.name, [(f.name, f.ordinal) for f in dll.functions]) for dll in info.delay_imports] == [
        ("USER32.dll", [("MessageBoxW", None), (None, 12)]), ("SHELL32.dll", [("ShellExecuteW", None)])]
    assert info.delay_import_count == 3 and info.import_count == 4
    assert [dll.name for dll in info.all_imports] == ["KERNEL32.dll", "USER32.dll", "USER32.dll", "SHELL32.dll"]
    # the imphash covers the import directory only, as in pefile
    assert info.import_tuples() == parse_pe(PEBuilder(pe32_plus=plus, imports=IMPORTS).build().bytes()).import_tuples()
    assert info.warnings == ()


def test_damaged_delay_imports(monkeypatch):
    built = PEBuilder(delay_imports=[("A.dll", ["a"]), ("B.dll", ["b"])]).build()
    raw = built.raw_of["didat"]
    built.u32(raw + 4, 0x7FFF0000)  # name of A.dll
    built.u32(raw + 32 + 16, 0)  # name table of B.dll
    info = parse_pe(built.bytes())
    assert info.delay_imports == ()
    assert any("DLL name at 0x7fff0000" in warning for warning in info.warnings)
    assert any("(B.dll): no import name table" in warning for warning in info.warnings)
    legacy = PEBuilder(delay_imports=[("A.dll", ["a"])], delay_legacy=True).build()
    legacy.u32(legacy.raw_of["didat"] + 4, 0x10)  # a VA below the image base
    assert parse_pe(legacy.bytes()).delay_imports == ()
    built = PEBuilder(delay_imports=[("A.dll", ["a"])]).build()
    name_table = struct.unpack_from("<I", built.data, built.raw_of["didat"] + 16)[0] - built.rva_of["didat"]
    built.u32(built.raw_of["didat"] + name_table, 0)
    info = parse_pe(built.bytes())
    assert any("(A.dll): no imported functions" in warning for warning in info.warnings)
    info = parse_pe(PEBuilder(directories={13: (0x7FFF0000, 64)}).build().bytes())
    assert any("delay-import descriptor 0 at RVA 0x7fff0000" in warning for warning in info.warnings)
    monkeypatch.setattr(pe_parser, "MAX_IMPORT_FAILURES", 0)
    built = PEBuilder(delay_imports=[("A.dll", ["a"]), ("B.dll", ["b"])]).build()
    built.u32(built.raw_of["didat"] + 4, 0x7FFF0000)
    info = parse_pe(built.bytes())
    assert any("too many damaged delay-import descriptors" in warning for warning in info.warnings)


def test_delay_import_limits(monkeypatch):
    monkeypatch.setattr(pe_parser, "MAX_IMPORTED_FUNCTIONS", 1)
    info = parse_pe(PEBuilder(delay_imports=[("A.dll", ["a"]), ("B.dll", ["b"])]).build().bytes())
    assert [dll.name for dll in info.delay_imports] == ["A.dll"]
    monkeypatch.setattr(pe_parser, "MAX_IMPORTED_FUNCTIONS", 0x2000)
    monkeypatch.setattr(pe_parser, "MAX_IMPORT_DESCRIPTORS", 1)
    info = parse_pe(PEBuilder(delay_imports=[("A.dll", ["a"]), ("B.dll", ["b"])]).build().bytes())
    assert any("only the first 1 delay-import descriptors" in warning for warning in info.warnings)


def test_flag_names_and_address_helpers():
    assert pe_parser.flag_names(0x2022, pe_parser.FILE_CHARACTERISTICS) == ["EXECUTABLE_IMAGE", "LARGE_ADDRESS_AWARE", "DLL"]
    assert pe_parser.flag_names(0x10040, pe_parser.DLL_CHARACTERISTICS) == ["DYNAMIC_BASE", "0x10000"]
    info = parse_pe(simple_pe())
    assert info.va_to_rva(info.image_base + 0x1000) == 0x1000
    assert info.va_to_rva(info.image_base - 1) is None and info.va_to_rva(info.image_base + 0x900000) is None
    text = info.sections[0]
    assert info.section_raw_range(text) == (text.pointer_to_raw_data, text.pointer_to_raw_data + text.size_of_raw_data)
    other = Section(99, "x", b"x".ljust(8, b"\x00"), 0, 0, 0, 0, 0)
    assert info.section_raw_range(other) == (0, 0)
