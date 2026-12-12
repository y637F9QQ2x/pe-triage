from __future__ import annotations

import math
import random
from collections import Counter
from types import SimpleNamespace

import pytest

from pe_builder import PEBuilder, SectionSpec, SCN_DATA
from pe_triage.core import entropy as entropy_module
from pe_triage.core.entropy import (
    histogram,
    range_entropies,
    region_entropy,
    section_entropy,
    shannon_entropy,
    span_entropies,
)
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


def _random_ranges(rng: random.Random, size: int):
    ranges = []
    for _ in range(rng.randint(0, 8)):
        start = rng.randint(-20, size + 20)
        kind = rng.randrange(4)
        if kind == 0:
            end = start  # empty
        elif kind == 1:
            end = start - rng.randint(1, 10)  # reversed
        else:
            end = start + rng.randint(1, size + 30)  # possibly past the end
        ranges.append((start, end))
    if ranges and rng.random() < 0.3:
        ranges.append(rng.choice(ranges))  # duplicates overlap completely
    return ranges


def test_span_entropies_equal_range_entropies_bit_for_bit():
    rng = random.Random(2024)
    for iteration in range(2000):
        size = rng.randint(0, 300)
        alphabet = rng.choice((b"\x00", b"ab", bytes(range(256)), b"\x00\x00\x00\xff"))
        data = bytes(rng.choice(alphabet) for _ in range(size))
        ranges = _random_ranges(rng, size)
        assert span_entropies(data, ranges) == range_entropies(data, ranges)[0], (iteration, ranges)
    assert span_entropies(b"abc", []) == []


def test_span_entropies_count_only_the_covered_bytes(monkeypatch):
    counted = []
    real = entropy_module._count

    def spy(view, poll, total):
        counted.append(len(view))
        return real(view, poll, total)

    monkeypatch.setattr(entropy_module, "_count", spy)
    rng = random.Random(77)
    for _ in range(200):
        size = rng.randint(0, 5000)
        data = bytes(size)
        ranges = _random_ranges(rng, size)
        counted.clear()
        span_entropies(data, ranges)
        covered = set()
        for start, end in ranges:
            covered.update(range(max(0, start), min(max(start, end), size)))
        assert sum(counted) <= len(covered)
    counted.clear()
    span_entropies(bytes(1 << 16), [(100, 200), (150, 300), (60000, 60010)])
    assert sum(counted) == 210  # the union, never the 64 KiB buffer


def test_counting_polls_once_per_mebibyte():
    calls = []
    data = bytes(3 * (1 << 20) + 5)
    assert histogram(data, lambda: calls.append(1)) == [len(data)] + [0] * 255
    assert len(calls) == 3
    calls.clear()
    histogram(bytes(1000), lambda: calls.append(1))
    assert calls == []  # small buffers never poll
    calls.clear()
    # range pieces below 1 MiB still add up: the running total decides
    ranges = [(index * 300000, (index + 1) * 300000) for index in range(10)]
    values, _ = range_entropies(data, ranges, lambda: calls.append(1))
    assert len(calls) == 3 and values == [0.0] * 10
    calls.clear()
    assert span_entropies(data, ranges, lambda: calls.append(1)) == [0.0] * 10
    assert len(calls) == 2  # 3,000,000 covered bytes

    class Stop(Exception):
        pass

    def stop():
        raise Stop()

    with pytest.raises(Stop):
        range_entropies(data, [], stop)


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
