from __future__ import annotations

import random

import pytest

from noise import noise as make_noise
from pe_builder import PEBuilder, SectionSpec, reference_pe_checksum
from pe_triage.core import checksum as checksum_module
from pe_triage.core.checksum import CHECKSUM_FIELD_OFFSET, checksum_field_offset, compute_pe_checksum
from pe_triage.core.errors import ParseError


def test_field_offset():
    assert CHECKSUM_FIELD_OFFSET == 64
    assert checksum_field_offset(0x80) == 0x80 + 24 + 64


@pytest.mark.parametrize("plus", [False, True])
def test_matches_the_reference_algorithm_and_the_stored_value(plus):
    built = PEBuilder(pe32_plus=plus, checksum="auto", imports=[("KERNEL32.dll", ["ExitProcess"])],
                      overlay=b"\x01\x02\x03").build()
    data = built.bytes()
    stored = int.from_bytes(data[built.checksum_offset:built.checksum_offset + 4], "little")
    assert compute_pe_checksum(data, built.checksum_offset) == stored == reference_pe_checksum(data, built.checksum_offset)


def test_known_answer_for_a_fixed_image():
    # Value computed with pefile 2024.8.26 PE.generate_checksum() for this exact image.
    built = PEBuilder(timestamp=0x5F3E9A1C, sections=[SectionSpec(b".text", bytes(range(256)) * 2)]).build()
    assert compute_pe_checksum(built.bytes(), built.checksum_offset) == KNOWN_CHECKSUM


KNOWN_CHECKSUM = 0x1736  # 5942; pefile 2024.8.26 and reference_pe_checksum agree on this synthetic image


def test_stored_field_is_ignored():
    built = PEBuilder().build()
    first = compute_pe_checksum(built.bytes(), built.checksum_offset)
    built.u32(built.checksum_offset, 0xDEADBEEF)
    assert compute_pe_checksum(built.bytes(), built.checksum_offset) == first


@pytest.mark.parametrize("seed", range(40))
def test_random_buffers_match_the_reference(seed):
    rng = random.Random(seed)
    data = bytes(rng.getrandbits(8) for _ in range(rng.randint(70, 3000)))
    offset = rng.randint(0, len(data) - 4)  # unaligned offsets and odd lengths included
    assert compute_pe_checksum(data, offset) == reference_pe_checksum(data, offset)
    assert compute_pe_checksum(bytearray(data), offset) == compute_pe_checksum(memoryview(data), offset)


def test_sixteen_bit_word_path_agrees():
    data = memoryview(make_noise(54, 4099))
    assert checksum_module._fold(checksum_module._word_sum(data, "H")) == checksum_module._fold(
        checksum_module._word_sum(data, "I")
    )


def test_all_zero_and_all_ones_buffers():
    zeros = bytes(128)
    assert compute_pe_checksum(zeros, 64) == reference_pe_checksum(zeros, 64) == 128
    ones = b"\xff" * 130
    assert compute_pe_checksum(ones, 64) == reference_pe_checksum(ones, 64)


def test_field_outside_the_data():
    for offset in (-1, 125, 1000):
        with pytest.raises(ParseError):
            compute_pe_checksum(bytes(128), offset)


def test_against_pefile_when_installed():
    pefile = pytest.importorskip("pefile")
    rng = random.Random(7)
    for index in range(10):
        built = PEBuilder(
            pe32_plus=bool(index % 2),
            sections=[SectionSpec(b".text", bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 3000))))],
            overlay=bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 9))),
        ).build()
        data = built.bytes()
        assert compute_pe_checksum(data, built.checksum_offset) == pefile.PE(data=data).generate_checksum()


# -- the big-integer remainder path equals the word sum ---------------------------------------

@pytest.mark.parametrize("seed", range(30))
def test_folded_sum_equals_the_folded_word_sum(seed):
    rng = random.Random(1000 + seed)
    data = memoryview(bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 5000))))
    assert checksum_module._folded_sum(data) == checksum_module._fold(checksum_module._word_sum(data, "H"))


@pytest.mark.parametrize("data", [b"", b"\x00", bytes(9), b"\xff\xff", b"\xff\xff" * 7, b"\xff", b"\x01\x00",
                                  b"\xfe\xff\x01\x00", b"\xff\xff\x00"])
def test_folded_sum_fold_edges(data):
    # an all-zero buffer folds to 0; a non-zero sum that is a multiple of 0xFFFF folds to 0xFFFF, never 0
    view = memoryview(data)
    assert checksum_module._folded_sum(view) == checksum_module._fold(checksum_module._word_sum(view, "H"))


def test_folded_sum_polls_between_chunks(monkeypatch):
    monkeypatch.setattr(checksum_module, "_CHUNK", 4)
    monkeypatch.setattr(checksum_module, "_POLL_EVERY", 2)
    calls = []
    data = memoryview(make_noise(55, 41))
    assert checksum_module._folded_sum(data, lambda: calls.append(1)) == checksum_module._fold(
        checksum_module._word_sum(data, "H"))
    assert len(calls) == 5  # chunks 2, 4, 6, 8 and 10 of 11
