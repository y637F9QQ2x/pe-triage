from __future__ import annotations

import array

import pytest

from pe_triage.core.errors import ParseError
from pe_triage.core.reader import ByteReader


def test_parse_error_is_a_value_error():
    assert issubclass(ParseError, ValueError)


@pytest.mark.parametrize("factory", [bytes, bytearray, lambda raw: memoryview(raw)])
def test_accepts_bytes_like_inputs(factory):
    reader = ByteReader(factory(b"\x01\x02\x03\x04\x05\x06\x07\x08"))
    assert len(reader) == 8
    assert reader.u8(0) == 1
    assert reader.u16(0) == 0x0201
    assert reader.u16(0, big_endian=True) == 0x0102
    assert reader.u32(0) == 0x04030201
    assert reader.u32(0, big_endian=True) == 0x01020304
    assert reader.u64(0) == 0x0807060504030201
    assert reader.u64(0, big_endian=True) == 0x0102030405060708


def test_rejects_other_types():
    for value in ("text", [1, 2], None, 5):
        with pytest.raises(TypeError):
            ByteReader(value)  # type: ignore[arg-type]


def test_non_contiguous_and_typed_views_are_normalised():
    reader = ByteReader(memoryview(b"a1b2c3")[::2])
    assert reader.bytes_at(0, 3) == b"abc"
    words = array.array("H", [0x0102, 0x0304])
    reader = ByteReader(memoryview(words))
    assert len(reader) == 4
    assert reader.view.readonly


def test_bounds():
    reader = ByteReader(b"abcd")
    assert reader.contains(0, 4)
    assert reader.contains(4, 0)
    assert not reader.contains(1, 4)
    assert not reader.contains(-1, 1)
    assert not reader.contains(0, -1)
    reader.require(0, 4)
    for offset, size in ((0, 5), (-1, 1), (3, 2), (0, -1)):
        with pytest.raises(ParseError):
            reader.require(offset, size)
    for method, offset in ((reader.u8, 4), (reader.u16, 3), (reader.u32, 1), (reader.u64, 0)):
        with pytest.raises(ParseError):
            method(offset)


def test_bytes_at_and_read_upto():
    reader = ByteReader(b"0123456789")
    assert reader.bytes_at(2, 3) == b"234"
    assert reader.bytes_at(10, 0) == b""
    with pytest.raises(ParseError):
        reader.bytes_at(8, 3)
    assert reader.read_upto(8, 5) == b"89"
    assert reader.read_upto(10, 5) == b""
    assert reader.read_upto(-1, 5) == b""
    assert reader.read_upto(0, 0) == b""
    assert reader.read_upto(0, -3) == b""


def test_cstring():
    reader = ByteReader(b"abc\x00def")
    assert reader.cstring(0, 16) == b"abc"
    assert reader.cstring(3, 16) == b""
    assert reader.cstring_upto(4, 16) == (b"def", False)
    assert reader.cstring_upto(0, 2) == (b"ab", False)
    with pytest.raises(ParseError):
        reader.cstring(4, 16)  # unterminated at the end of the buffer
    with pytest.raises(ParseError):
        reader.cstring(0, 3)  # terminator beyond max_length
    with pytest.raises(ParseError):
        reader.cstring(0, 0)
    with pytest.raises(ParseError):
        reader.cstring(7, 4)
    with pytest.raises(ParseError):
        reader.cstring_upto(-1, 4)
