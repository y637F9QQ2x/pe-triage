from __future__ import annotations

import struct

import pytest

from pe_builder import PEBuilder, default_clr_streams, metadata_root
from pe_triage.core.clr import CLR_HEADER_SIZE, clr_flag_names, parse_clr_header
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.reader import ByteReader


def _parsed(**options):
    built = PEBuilder(clr=True, **options).build()
    return built, parse_pe(built.bytes())


def test_a_valid_header():
    built, info = _parsed(clr_flags=0x9)
    clr = info.clr
    assert clr is not None and clr.valid and clr.problems == () and clr.notes == ()
    assert info.is_dotnet and info.has_clr_directory
    assert clr.cb == CLR_HEADER_SIZE and clr.runtime_version == "2.5"
    assert clr.metadata_version == "v4.0.30319"
    assert [stream.name for stream in clr.streams] == ["#~", "#Strings", "#US", "#GUID", "#Blob"]
    assert clr.il_only and not clr.native_entry_point
    assert clr.entry_point == 0x06000001
    offset, size = clr.stream("#Strings")
    assert built.bytes()[offset:offset + size].startswith(b"\x00<Module>\x00")
    assert clr.stream("#Missing") is None
    assert clr_flag_names(clr.flags) == ["ILONLY", "STRONGNAMESIGNED"]


def test_flag_names():
    assert clr_flag_names(0) == []
    assert clr_flag_names(0x10 | 0x20000 | 0x40000000) == ["NATIVE_ENTRYPOINT", "32BITPREFERRED", "0x40000000"]


@pytest.mark.parametrize(
    "options, problem",
    [
        (dict(clr_cb=0x40), "header size field cb is 0x40"),
        (dict(clr_metadata=b"XXXX" + b"\x00" * 60), "does not start with the BSJB signature"),
        (dict(clr_streams=[("#Strings", b"\x00"), ("#GUID", b"\x00" * 16)]), "no table stream"),
    ],
)
def test_invalid_headers(options, problem):
    _, info = _parsed(**options)
    assert info.clr is not None and not info.clr.valid
    assert any(problem in text for text in info.clr.problems)
    assert not info.is_dotnet and info.has_clr_directory


def test_directory_pointing_nowhere_or_at_an_empty_metadata_directory():
    info = parse_pe(PEBuilder(directories={14: (0x7FFF0000, 0x48)}).build().bytes())
    assert info.clr.problems == ("the CLR header is not backed by file data",)
    built = PEBuilder(clr=True).build()
    header = built.raw_of["clr"]
    built.u32(header + 8, 0).u32(header + 12, 0)
    assert "the metadata directory is empty" in parse_pe(built.bytes()).clr.problems
    built = PEBuilder(clr=True).build()
    built.u32(built.raw_of["clr"] + 8, 0x7FFF0000)
    assert any("is not backed by file data" in text for text in parse_pe(built.bytes()).clr.problems)


def test_bad_version_strings_and_stream_tables():
    built = PEBuilder(clr=True).build()
    root = built.raw_of["clr"] + 72
    built.u32(root + 12, 4000)
    assert any("version string length" in text for text in parse_pe(built.bytes()).clr.problems)
    # a stream header that runs out of the metadata
    built = PEBuilder(clr=True).build()
    root = built.raw_of["clr"] + 72
    version_length = struct.unpack_from("<I", built.data, root + 12)[0]
    built.u16(root + 16 + version_length + 2, 200)
    clr = parse_pe(built.bytes()).clr
    assert any("metadata streams declared" in text for text in clr.notes)


def test_obfuscator_style_stream_tables_are_noted():
    streams = default_clr_streams() + [("#~", b"\x00" * 8), ("#Junk", b"\x01"), ("#-", b"\x00" * 4)]
    _, info = _parsed(clr_streams=streams)
    notes = " | ".join(info.clr.notes)
    assert info.clr.valid
    assert "duplicate metadata streams: '#~'" in notes
    assert "non-standard metadata streams: '#Junk'" in notes
    assert "both the compressed (#~) and the uncompressed (#-)" in notes
    six = default_clr_streams() + [("#Pdb", b"\x00" * 4)]
    assert "6 metadata streams (5 is standard)" in parse_pe(PEBuilder(clr=True, clr_streams=six).build().bytes()).clr.notes


def test_unusual_cb_and_small_directory_are_notes_only():
    built = PEBuilder(clr=True, clr_cb=0x50).build()
    built.u32(built.directory(14) + 4, 0x40)
    clr = parse_pe(built.bytes()).clr
    assert clr.valid
    assert any("cb is 0x50" in text for text in clr.notes)
    assert any("directory is 64 bytes" in text for text in clr.notes)


def test_unterminated_and_oversized_streams():
    name = "#" + "x" * 40
    clr = parse_pe(PEBuilder(clr=True, clr_metadata=metadata_root([("#~", b"\x00"), (name, b"\x00")])).build().bytes()).clr
    assert any("not terminated within 32 bytes" in text for text in clr.notes)
    metadata = bytearray(metadata_root([("#~", b"\x00" * 8)]))
    struct.pack_into("<I", metadata, 16 + 12 + 4 + 4, 0x10000)  # #~ size far beyond the metadata
    clr = parse_pe(PEBuilder(clr=True, clr_metadata=bytes(metadata)).build().bytes()).clr
    assert any("extends beyond the metadata" in text for text in clr.notes)
    assert clr.streams[0].size < 0x10000


def test_parser_never_raises_on_truncated_input():
    data = PEBuilder(clr=True).build().bytes()
    reader = ByteReader(data[:100])
    assert parse_clr_header(reader, lambda rva: 90, 0x1000, 72).problems
    full = ByteReader(data)
    info = parse_pe(data)
    header = parse_clr_header(full, info.rva_to_offset, info.clr.directory_rva, 72)
    assert header == info.clr
    assert parse_clr_header(full, lambda rva: None, 0, 0).problems == ("the CLR header is not backed by file data",)
