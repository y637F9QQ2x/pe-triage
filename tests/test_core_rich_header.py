from __future__ import annotations

import hashlib
import random
import struct

import pytest

from pe_builder import PEBuilder, encode_rich, reference_rich_key
from pe_triage.core import rich_header as rich_module
from pe_triage.core.errors import ParseError
from pe_triage.core.rich_header import RichEntry, compute_rich_checksum, parse_rich_header

# Known-answer vector: the first 0x108 bytes (DOS header, DOS stub and Rich
# header, up to e_lfanew) of python.exe 3.14.6 for x64 as published on
# python.org, linked by Microsoft link.exe 14.44.  The key was computed by
# link.exe; the expected entries, key and Rich header hash were cross-checked
# with pefile 2024.8.26 (parse_rich_header and get_rich_header_hash).
PYTHON_EXE_HEADER = bytes.fromhex(
    "4d5a90000300000004000000ffff0000b800000000000000400000000000000000000000000000000000000000000000"
    "000000000000000000000000080100000e1fba0e00b409cd21b8014ccd21546869732070726f6772616d2063616e6e6f"
    "742062652072756e20696e20444f53206d6f64652e0d0d0a2400000000000000b317ab7ff776c52cf776c52cf776c52c"
    "fe0e562cfd76c52c70ffc42df576c52c70ffc62df476c52c70ffc12dfd76c52c70ffc02de576c52c6cffc42df476c52c"
    "8ef7c42df576c52cf776c42cc476c52c6cffc82df676c52c6cff3a2cf676c52c6cffc72df676c52c52696368f776c52c"
    "000000000000000000000000000000000000000000000000"
)
PYTHON_EXE_ENTRIES = [
    (147, 30729, 10), (257, 35207, 2), (259, 35207, 3), (260, 35207, 10), (261, 35207, 18), (257, 35227, 3),
    (257, 33145, 2), (1, 0, 51), (269, 35227, 1), (255, 35227, 1), (258, 35227, 1),
]


def test_known_answer_from_link_exe():
    assert len(PYTHON_EXE_HEADER) == 0x108
    header = parse_rich_header(PYTHON_EXE_HEADER)
    assert header is not None
    assert header.key == 0x2CC576F7
    assert header.checksum_valid
    assert header.computed_checksum == 0x2CC576F7
    assert header.offset == 0x80
    assert header.end == 0xF0
    assert header.padding_valid
    assert [(e.tool_id, e.version, e.count) for e in header.entries] == PYTHON_EXE_ENTRIES
    assert header.richhash == "e85c735bfbc8eaf7641b662cb7240dda"
    assert header.clear_data[:4] == b"DanS"
    assert header.richhash == hashlib.md5(header.clear_data).hexdigest()


def test_known_answer_checksum_function():
    entries = [RichEntry(*item) for item in PYTHON_EXE_ENTRIES]
    assert compute_rich_checksum(PYTHON_EXE_HEADER[:0x80], entries) == 0x2CC576F7
    # e_lfanew (bytes 0x3C-0x3F) does not take part in the checksum
    changed = bytearray(PYTHON_EXE_HEADER[:0x80])
    changed[0x3C:0x40] = b"\xff\xff\xff\xff"
    assert compute_rich_checksum(bytes(changed), entries) == 0x2CC576F7
    changed[0x3B] ^= 1
    assert compute_rich_checksum(bytes(changed), entries) != 0x2CC576F7


def test_comp_id():
    assert RichEntry(0x104, 30148, 12).comp_id == (0x104 << 16) | 30148


@pytest.mark.parametrize("seed", range(30))
def test_round_trip_through_the_builder(seed):
    rng = random.Random(seed)
    entries = [(rng.randrange(0x10000), rng.randrange(0x10000), rng.randrange(1, 1 << 32))
               for _ in range(rng.randint(0, 40))]
    data = PEBuilder(rich=entries).build().bytes()
    header = parse_rich_header(data)
    assert header is not None
    assert [(e.tool_id, e.version, e.count) for e in header.entries] == entries
    assert header.checksum_valid and header.padding_valid
    assert header.key == reference_rich_key(data[:0x80], entries)


@pytest.mark.parametrize("seed", range(30))
def test_checksum_matches_the_reference(seed):
    rng = random.Random(1000 + seed)
    prefix = bytes(rng.getrandbits(8) for _ in range(rng.randint(0x40, 0x200)))
    entries = [(rng.randrange(0x10000), rng.randrange(0x10000), rng.randrange(1 << 32)) for _ in range(rng.randint(0, 20))]
    assert compute_rich_checksum(prefix, [RichEntry(*item) for item in entries]) == reference_rich_key(prefix, entries)


def test_forged_key_is_reported():
    data = PEBuilder(rich=[(0x104, 30148, 12)], rich_key=0x12345678).build().bytes()
    header = parse_rich_header(data)
    assert header is not None
    assert header.key == 0x12345678
    assert not header.checksum_valid
    assert header.computed_checksum == reference_rich_key(data[:0x80], [(0x104, 30148, 12)])
    assert [(e.tool_id, e.version, e.count) for e in header.entries] == [(0x104, 30148, 12)]


def test_edited_entry_invalidates_the_checksum():
    data = bytearray(PYTHON_EXE_HEADER)
    data[0x80 + 16 + 4] ^= 0x01  # count of the first entry
    header = parse_rich_header(bytes(data))
    assert header is not None and not header.checksum_valid


def test_no_rich_header():
    assert parse_rich_header(PEBuilder().build().bytes()) is None
    assert parse_rich_header(PYTHON_EXE_HEADER[:0x3C] + struct.pack("<I", 0x48) + PYTHON_EXE_HEADER[0x40:]) is None


def test_not_a_dos_header():
    with pytest.raises(ParseError):
        parse_rich_header(b"MZ" + b"\x00" * 10)
    with pytest.raises(ParseError):
        parse_rich_header(b"XX" + PYTHON_EXE_HEADER[2:])


def test_marker_without_dans_and_misaligned_layout():
    data = bytearray(PYTHON_EXE_HEADER)
    data[0x80:0x84] = b"\x00\x00\x00\x00"  # destroy DanS
    assert parse_rich_header(bytes(data)) is None
    # a stray DWORD between padding and entries breaks the 8-byte pairing
    prefix = PYTHON_EXE_HEADER[:0x80]
    rich = encode_rich(prefix, [(1, 2, 3)])
    key = struct.unpack_from("<I", rich, len(rich) - 4)[0]
    odd = rich[:16] + struct.pack("<I", 7 ^ key) + rich[16:]
    blob = bytearray(prefix + odd + b"\x00" * 16)
    struct.pack_into("<I", blob, 0x3C, len(blob))
    assert parse_rich_header(bytes(blob)) is None


def test_first_valid_marker_wins():
    prefix = bytearray(PYTHON_EXE_HEADER[:0x80])
    rich = encode_rich(bytes(prefix), [(5, 6, 7)])
    decoy = b"Rich\x01\x02\x03\x04"
    blob = bytearray(prefix + decoy + rich + b"\x00" * 8)
    struct.pack_into("<I", blob, 0x3C, len(blob))
    header = parse_rich_header(bytes(blob))
    assert header is not None
    assert header.offset == 0x88
    assert [(e.tool_id, e.version, e.count) for e in header.entries] == [(5, 6, 7)]


def test_padding_flag():
    data = bytearray(PYTHON_EXE_HEADER)
    data[0x84] ^= 0xFF
    header = parse_rich_header(bytes(data))
    assert header is not None
    assert not header.padding_valid


def test_marker_candidates_are_bounded(monkeypatch):
    blob = bytearray(b"MZ" + b"\x00" * 0x3E + b"Rich" * 4000)
    struct.pack_into("<I", blob, 0x3C, len(blob))
    assert parse_rich_header(bytes(blob)) is None
    monkeypatch.setattr(rich_module, "MAX_RICH_CANDIDATES", 1)
    prefix = bytes(PYTHON_EXE_HEADER[:0x80])
    second = bytearray(prefix + b"Rich\x00\x00\x00\x00" + encode_rich(prefix, [(1, 1, 1)]) + b"\x00" * 8)
    struct.pack_into("<I", second, 0x3C, len(second))
    assert parse_rich_header(bytes(second)) is None


def test_scan_stops_at_e_lfanew_and_the_scan_limit():
    data = bytearray(PYTHON_EXE_HEADER)
    struct.pack_into("<I", data, 0x3C, 0xD0)  # PE header before the marker
    assert parse_rich_header(bytes(data)) is None


def test_against_pefile_when_installed():
    pefile = pytest.importorskip("pefile")
    for seed in range(5):
        rng = random.Random(seed)
        entries = [(rng.randrange(0x10000), rng.randrange(0x10000), rng.randrange(1, 1000)) for _ in range(rng.randint(1, 15))]
        data = PEBuilder(rich=entries).build().bytes()
        reference = pefile.PE(data=data)
        header = parse_rich_header(data)
        assert [value for e in header.entries for value in (e.comp_id, e.count)] == reference.RICH_HEADER.values
        assert header.richhash == reference.get_rich_header_hash()
        assert header.key == reference.RICH_HEADER.checksum


def test_decoder_rejects_a_marker_without_room_for_the_key():
    from pe_triage.core.reader import ByteReader

    reader = ByteReader(PYTHON_EXE_HEADER[:0xEC])  # "Rich" present, key cut off
    assert rich_module._decode_at(reader, 0xE8) is None
    assert parse_rich_header(PYTHON_EXE_HEADER[:0xEC]) is None
