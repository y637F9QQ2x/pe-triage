from __future__ import annotations

import math
import random
from collections import Counter
from types import SimpleNamespace

import pytest

from pe_builder import PEBuilder, SectionSpec, SCN_DATA
from pe_triage.core.entropy import region_entropy, section_entropy, shannon_entropy
from pe_triage.core.pe_parser import parse_pe


def _reference(data: bytes) -> float:
    """H = -sum(p * log(p, 2)), the textbook definition (and pefile's formula)."""
    if not data:
        return 0.0
    total = 0.0
    for count in Counter(data).values():
        p = count / len(data)
        total -= p * math.log(p, 2)
    return total


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"", 0.0),
        (b"\x00" * 1000, 0.0),
        (b"ab" * 500, 1.0),
        (b"abcd" * 100, 2.0),
        (bytes(range(256)), 8.0),
        (bytes(range(256)) * 16, 8.0),
        # -(3/4 log2 3/4 + 1/4 log2 1/4)
        (b"aaab", 0.8112781244591328),
    ],
)
def test_known_answers(data, expected):
    assert shannon_entropy(data) == pytest.approx(expected, abs=1e-12)


@pytest.mark.parametrize("seed", range(25))
def test_matches_the_textbook_formula(seed):
    rng = random.Random(seed)
    data = bytes(rng.choice(b"abcdefgh\x00\xff") for _ in range(rng.randint(1, 4000)))
    assert shannon_entropy(data) == pytest.approx(_reference(data), abs=1e-12)
    assert 0.0 <= shannon_entropy(data) <= 8.0


def test_deterministic_and_input_types():
    data = bytes(random.Random(3).getrandbits(8) for _ in range(5000))
    value = shannon_entropy(data)
    assert shannon_entropy(bytearray(data)) == value
    assert shannon_entropy(memoryview(data)) == value
    assert shannon_entropy(data) == value


def test_region_entropy_clamps():
    data = b"\x00" * 10 + bytes(range(256))
    assert region_entropy(data, 10, 10 + 256) == pytest.approx(8.0)
    assert region_entropy(data, -100, 10) == 0.0
    assert region_entropy(data, 10, 10_000) == pytest.approx(8.0)
    assert region_entropy(data, 500, 600) == 0.0
    assert region_entropy(data, 20, 5) == 0.0


def test_section_entropy_on_a_synthetic_image():
    built = PEBuilder(sections=[
        SectionSpec(b".text", bytes(range(256)) * 2),
        SectionSpec(b".data", b"\x00" * 512, SCN_DATA),
        SectionSpec(b".bss", b"", SCN_DATA, virtual_size=0x1000, raw_size=0),
    ]).build()
    data = built.bytes()
    info = parse_pe(data)
    values = section_entropy(data, info.sections)
    assert [name for name, _ in values] == [".text", ".data", ".bss"]
    assert values[0][1] == pytest.approx(8.0)
    assert values[1][1] == 0.0
    assert values[2][1] == 0.0


def test_section_entropy_accepts_any_objects_and_clamps_to_the_file():
    data = bytes(range(256))
    sections = [
        SimpleNamespace(name="a", pointer_to_raw_data=0, size_of_raw_data=1000),
        SimpleNamespace(name="b", pointer_to_raw_data=5000, size_of_raw_data=10),
    ]
    assert section_entropy(data, sections) == [("a", pytest.approx(8.0)), ("b", 0.0)]
    assert section_entropy(data, []) == []


def test_against_pefile_when_installed():
    pefile = pytest.importorskip("pefile")
    rng = random.Random(11)
    built = PEBuilder(sections=[
        SectionSpec(b".text", bytes(rng.getrandbits(8) for _ in range(3000))),
        SectionSpec(b".rdata", b"hello world" * 40, SCN_DATA),
    ]).build()
    data = built.bytes()
    ours = section_entropy(data, parse_pe(data).sections)
    for (_, value), section in zip(ours, pefile.PE(data=data).sections):
        assert value == pytest.approx(section.get_entropy(), abs=1e-9)
