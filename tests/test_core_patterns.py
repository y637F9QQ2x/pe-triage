from __future__ import annotations

import random

import pytest

from pe_triage.core import patterns as patterns_module
from pe_triage.core.errors import ParseError
from pe_triage.core.patterns import BytePattern


def test_full_and_nibble_wildcards():
    pattern = BytePattern.parse("60 ?? A? ?0 be")
    assert pattern.values == (0x60, None, None, None, 0xBE)
    assert len(pattern) == 5
    assert pattern.matches(bytes([0x60, 0x11, 0xA7, 0x30, 0xBE]))
    assert not pattern.matches(bytes([0x60, 0x11, 0xB7, 0x30, 0xBE]))  # high nibble must be A
    assert not pattern.matches(bytes([0x60, 0x11, 0xA7, 0x31, 0xBE]))  # low nibble must be 0
    assert pattern.matches(b"xx" + bytes([0x60, 0, 0xAF, 0xF0, 0xBE]), 2)
    assert not pattern.matches(b"\x60", 0) and not pattern.matches(bytes(5), -1)


@pytest.mark.parametrize("text", ["", "?? ??", "?", "G0", "0", "000", "6?6", "??0", "x?"])
def test_invalid_patterns(text):
    with pytest.raises(ParseError):
        BytePattern.parse(text)


def test_length_limit(monkeypatch):
    monkeypatch.setattr(patterns_module, "MAX_PATTERN_TOKENS", 4)
    BytePattern.parse("00 01 02 03")
    with pytest.raises(ParseError, match="longer than 4"):
        BytePattern.parse("00 01 02 03 04")


def test_anchor_is_the_longest_fixed_run():
    assert BytePattern.parse("00 ?? 01 02 03 ?? 04 05").anchor() == (2, b"\x01\x02\x03")
    assert BytePattern.parse("?? 0? 41").anchor() == (2, b"A")
    assert BytePattern.parse("A? ?B").anchor() == (0, b"")


def test_search():
    pattern = BytePattern.parse("DE ?? BE EF")
    data = b"\x00" * 10 + b"\xde\x01\xbe\xef" + b"\x00" * 4 + b"\xde\x02\xbe\xef"
    assert pattern.search(data) == 10
    assert pattern.search(data, 11) == 18
    assert pattern.search(data, 0, 13) == -1  # the match must end before the end bound
    assert pattern.search(data, 19) == -1
    assert pattern.search(b"") == -1
    # anchor hits that do not verify are skipped, the limit bounds the work
    noisy = b"\xbe\xef" * 50 + b"\xde\x00\xbe\xef"
    assert pattern.search(noisy) == 100
    assert pattern.search(noisy, limit=3) == -1
    # a pattern without a fully fixed byte is verified at every offset
    nibbles = BytePattern.parse("A? ?B")
    assert nibbles.search(b"\x00\xa1\x2b") == 1
    assert nibbles.search(b"\x00" * 100, limit=10) == -1


def test_search_agrees_with_matches_on_random_data():
    rng = random.Random(5)
    for _ in range(300):
        tokens = [rng.choice(["??", "?1", "1?", "01", "11", "AB"]) for _ in range(rng.randint(1, 5))]
        if all(token == "??" for token in tokens):
            continue
        pattern = BytePattern.parse(" ".join(tokens))
        data = bytes(rng.choice(b"\x01\x11\xab\x1b\xa1") for _ in range(rng.randint(0, 40)))
        expected = next((offset for offset in range(len(data)) if pattern.matches(data, offset)), -1)
        assert pattern.search(data) == expected


def test_patterns_built_without_masks_still_match():
    legacy = BytePattern("60 ??", (0x60, None))
    assert legacy.matches(b"\x60\x99") and not legacy.matches(b"\x61\x99")
