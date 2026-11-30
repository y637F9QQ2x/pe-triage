from __future__ import annotations

import struct

import pytest

from pe_builder import PEBuilder, SectionSpec
from pe_triage.core import exports as exports_module
from pe_triage.core.exports import parse_export_directory
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.reader import ByteReader


def _exports(**options):
    built = PEBuilder(dll=True, **options).build()
    return built, parse_pe(built.bytes()).exports


def test_names_ordinals_and_forwarders():
    built, exports = _exports(exports=["Zeta", ("Alpha", 0x1010), ("Fwd", "NTDLL.RtlAllocateHeap")],
                              export_name="demo.dll")
    assert exports.name == "demo.dll" and exports.problems == ()
    assert exports.time_date_stamp == PEBuilder().timestamp
    assert exports.ordinal_base == 1 and exports.number_of_functions == 3 and exports.number_of_names == 3
    by_name = {item.name: item for item in exports.functions}
    assert by_name["Zeta"].rva == built.section_rvas[0] and by_name["Zeta"].ordinal == 1
    assert by_name["Alpha"].rva == 0x1010 and by_name["Alpha"].forwarder is None
    assert by_name["Fwd"].forwarder == "NTDLL.RtlAllocateHeap"
    assert exports.forwarded == (by_name["Fwd"],)


def test_no_export_directory():
    assert parse_pe(PEBuilder().build().bytes()).exports is None


def test_damaged_directories():
    info = parse_pe(PEBuilder(directories={0: (0x7FFF0000, 40)}).build().bytes())
    assert info.exports.problems == ("the export directory is not backed by file data",)
    built = PEBuilder(dll=True, exports=["A", "B"]).build()
    raw = built.raw_of["edata"]
    built.u32(raw + 12, 0x7FFF0000)  # DLL name
    built.u32(raw + 20, 0x20000)  # NumberOfFunctions beyond 16 bits
    built.u32(raw + 24, 0x30000)  # NumberOfNames > NumberOfFunctions
    problems = " | ".join(parse_pe(built.bytes()).exports.problems)
    assert "DLL name at RVA 0x7fff0000" in problems
    assert "more than the 65536 possible ordinals" in problems
    assert "NumberOfNames (196608) is larger than NumberOfFunctions (131072)" in problems
    assert "export name table entry 2 is not backed" in problems or "export address table entry" in problems


def test_unreadable_tables_and_names():
    built = PEBuilder(dll=True, exports=["A", "B"]).build()
    raw = built.raw_of["edata"]
    rva = built.rva_of["edata"]
    names = struct.unpack_from("<I", built.data, raw + 32)[0] - rva
    built.u32(raw + names, 0x7FFF0000)
    built.u32(raw + 28, 0x7FFF0000)  # AddressOfFunctions
    exports = parse_pe(built.bytes()).exports
    assert any("export name 0 is not backed" in text for text in exports.problems)
    assert any("export address table entry 0" in text for text in exports.problems)
    assert exports.functions == ()


def test_unused_ordinals_and_long_names(monkeypatch):
    built = PEBuilder(dll=True, exports=[("A", 0), ("B", 0x1000)]).build()
    exports = parse_pe(built.bytes()).exports
    assert [item.name for item in exports.functions] == ["B"]  # address 0: unused ordinal
    monkeypatch.setattr(exports_module, "MAX_EXPORT_NAME", 4)
    exports = parse_pe(PEBuilder(dll=True, exports=["A"], export_name="verylong.dll").build().bytes()).exports
    assert exports.name == "very"
    assert any("not terminated within 4 bytes" in text for text in exports.problems)


def test_export_count_cap(monkeypatch):
    monkeypatch.setattr(exports_module, "MAX_EXPORTS", 2)
    exports = parse_pe(PEBuilder(dll=True, exports=["A", "B", "C"]).build().bytes()).exports
    assert len(exports.functions) == 2
    assert any("3 exports declared; only the first 2 are read" in text for text in exports.problems)


def test_direct_call_with_a_short_buffer():
    exports = parse_export_directory(ByteReader(b"\x00" * 10), lambda rva: 0, 0x1000, 40)
    assert exports.problems == ("the export directory is not backed by file data",)


@pytest.mark.parametrize("forwarder", ["", "X"])
def test_forwarder_strings_outside_the_file_are_empty(forwarder):
    built = PEBuilder(dll=True, exports=[("F", "KERNEL32.Sleep")],
                      sections=[SectionSpec(b".text", b"\xc3" * 16)]).build()
    raw = built.raw_of["edata"]
    eat = struct.unpack_from("<I", built.data, raw + 28)[0] - built.rva_of["edata"]
    target = struct.unpack_from("<I", built.data, raw + eat)[0]
    data = bytearray(built.data)
    offset = raw + target - built.rva_of["edata"]
    data[offset:offset + 14] = (forwarder.encode() + b"\x00").ljust(14, b"\x00")
    assert parse_pe(bytes(data)).exports.functions[0].forwarder == forwarder
