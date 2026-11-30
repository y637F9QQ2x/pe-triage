from __future__ import annotations

import struct

import pytest

from pe_builder import win_certificate
from pe_triage.core import certificate as certificate_module
from pe_triage.core.certificate import der_length, parse_certificates
from pe_triage.core.reader import ByteReader


def _table(blob: bytes, offset: int = 8, size=None, prefix: bytes = b"\x00" * 8):
    data = prefix + blob
    return parse_certificates(ByteReader(data), offset, len(blob) if size is None else size)


@pytest.mark.parametrize(
    "data, expected",
    [(b"\x30\x05abcde", 7), (b"\x30\x81\x80" + b"x" * 0x80, 0x83), (b"\x30\x82\x01\x00", 0x104),
     (b"\x30\x80", None), (b"\x30\x85\x01\x02\x03\x04\x05", None), (b"\x31\x05", None), (b"\x30", None),
     (b"\x30\x82\x01", None)],
)
def test_der_lengths(data, expected):
    assert der_length(data) == expected


def test_a_well_formed_signature():
    table = _table(win_certificate(64))
    assert table.problems == () and table.slack == 0
    (entry,) = table.entries
    assert entry.revision == 0x0200 and entry.certificate_type == 2
    assert entry.der_length == 68 and entry.trailing == 0 and not entry.trailing_nonzero


def test_data_appended_inside_the_signed_blob_is_measured():
    entry = _table(win_certificate(64, extra=b"PAYLOAD!" * 4)).entries[0]
    assert entry.trailing >= 32 and entry.trailing_nonzero
    zero_padding = _table(win_certificate(61)).entries[0]
    assert zero_padding.trailing == 0  # the 8-byte alignment comes after the entry


def test_slack_after_the_last_entry():
    table = _table(win_certificate(64) + b"\x00" * 16 + b"tail-data")
    assert table.slack >= 8 and table.slack_nonzero


def test_malformed_entries():
    table = parse_certificates(ByteReader(b"\x00" * 3 + win_certificate(64)), 3, 72)
    assert any("not 8-byte aligned" in text for text in table.problems)
    table = _table(struct.pack("<IHH", 4, 0x200, 2) + b"\x00" * 8)
    assert any("dwLength 4" in text for text in table.problems)
    table = _table(struct.pack("<IHH", 500, 0x200, 2) + b"\x00" * 8)
    assert any("runs past the directory" in text for text in table.problems)
    table = _table(win_certificate(64, revision=0x0300, kind=9))
    assert any("revision 0x0300" in text for text in table.problems)
    assert any("type 0x0009" in text for text in table.problems)
    short = struct.pack("<IHH", 16, 0x200, 2) + b"\x30\x82\x10\x00" + b"\x00" * 4
    assert any("claims 4100 bytes" in text for text in _table(short).problems)
    assert any("extends beyond the end of the file" in text for text in _table(win_certificate(8), size=4096).problems)


def test_entry_cap(monkeypatch):
    monkeypatch.setattr(certificate_module, "MAX_CERTIFICATES", 2)
    table = _table(win_certificate(8) * 3)
    assert len(table.entries) == 2
    assert any("more than 2 certificate entries" in text for text in table.problems)
