from __future__ import annotations

import os
import random
import struct
import time

import pytest

from pe_builder import win_certificate
from pe_triage.core import certificate as certificate_module
from pe_triage.core.certificate import (
    MAX_CERTIFICATES,
    WIN_CERT_REVISION_1_0,
    WIN_CERT_REVISION_2_0,
    WIN_CERT_TYPE_PKCS_SIGNED_DATA,
    CertificateEntry,
    CertificateTable,
    der_length,
    parse_certificates,
)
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


def _reference(reader: ByteReader, offset: int, size: int) -> CertificateTable:
    """The implementation before the windowed zero checks (it copied every entry body and the slack)."""
    header = struct.Struct("<IHH")
    problems = []
    entries = []
    end = offset + size
    if offset % 8:
        problems.append(f"the certificate table offset {offset:#x} is not 8-byte aligned")
    if end > len(reader):
        problems.append("the certificate table extends beyond the end of the file")
        end = len(reader)
    position = offset
    while position + header.size <= end and len(entries) < MAX_CERTIFICATES:
        length, revision, kind = header.unpack_from(reader.view, position)
        if length < header.size:
            problems.append(f"certificate entry at {position:#x} has dwLength {length}")
            break
        if position + length > end:
            problems.append(f"certificate entry at {position:#x} ({length} bytes) runs past the directory")
            length = end - position
        body = reader.read_upto(position + header.size, length - header.size)
        der = der_length(body[:8]) if kind == WIN_CERT_TYPE_PKCS_SIGNED_DATA else None
        trailing = 0
        nonzero = False
        if der is not None:
            if der > len(body):
                problems.append(f"the PKCS#7 data at {position:#x} claims {der} bytes but the entry holds {len(body)}")
            else:
                tail = body[der:]
                trailing = len(tail)
                nonzero = any(tail)
        if revision not in (WIN_CERT_REVISION_1_0, WIN_CERT_REVISION_2_0):
            problems.append(f"certificate entry at {position:#x} has revision {revision:#06x}")
        if kind not in (1, 2, 4):
            problems.append(f"certificate entry at {position:#x} has type {kind:#06x}")
        entries.append(CertificateEntry(position, length, revision, kind, der, trailing, nonzero))
        position += (length + 7) & ~7
    slack = max(0, end - position)
    tail = reader.read_upto(position, slack) if slack else b""
    if len(entries) >= MAX_CERTIFICATES and slack:
        problems.append(f"more than {MAX_CERTIFICATES} certificate entries; the rest are ignored")
    return CertificateTable(offset, size, tuple(entries), tuple(problems), slack, any(tail))


def _random_table(rng: random.Random, chunk: int) -> bytes:
    blob = bytearray()
    for _ in range(rng.randint(0, 4)):
        body_size = rng.choice((0, 1, 2, 7, chunk - 1, chunk, chunk + 1, rng.randint(0, 4 * chunk)))
        kind = rng.choice((1, 2, 2, 2, 4, 9))
        der = rng.choice((b"\x30\x00", b"\x30\x05", b"\x30\x81\x10", b"\x30\x82\x00\x20", b"\x31\x00", b""))
        body = bytearray(der[:body_size]) + bytearray(max(0, body_size - len(der)))
        for _ in range(rng.randint(0, 2)):  # a non-zero byte just before, at or after a chunk boundary
            if body:
                position = min(len(body) - 1, max(0, rng.choice((chunk - 1, chunk, chunk + 1, rng.randrange(len(body))))))
                body[position] = rng.randint(1, 255)
        length = 8 + len(body) if rng.random() < 0.85 else rng.choice((0, 4, 8 + len(body) + 24))
        blob += struct.pack("<IHH", length, rng.choice((0x100, 0x200, 0x300)), kind) + body
        blob += bytes(-len(blob) % 8) if rng.random() < 0.8 else b""
    tail = bytearray(rng.choice((0, 1, 7, 8, chunk, chunk + 3)))
    if tail and rng.random() < 0.5:
        tail[rng.choice((0, len(tail) - 1, min(len(tail) - 1, chunk)))] = 1
    return bytes(blob + tail)


@pytest.mark.parametrize("chunk", [16, 1 << 20])
def test_windowed_zero_checks_match_the_copying_implementation(monkeypatch, chunk):
    monkeypatch.setattr(certificate_module, "_ZERO_SCAN", chunk)
    rng = random.Random(1300 + chunk)
    for iteration in range(2000 if chunk == 16 else 300):
        blob = _random_table(rng, chunk if chunk == 16 else 64)
        prefix = bytes(rng.choice((0, 3, 8)))
        data = prefix + blob + bytes(rng.choice((0, 5)))
        reader = ByteReader(data)
        offset = len(prefix)
        size = len(blob) + rng.choice((0, 0, -3, 9, 100))
        assert parse_certificates(reader, offset, max(0, size)) == _reference(reader, offset, max(0, size)), iteration


def test_large_zero_regions_are_checked_without_copies():
    size = 64 * 1024 * 1024
    started = time.perf_counter()
    zeros = bytes(8 + size)
    table = parse_certificates(ByteReader(zeros), 8, size)  # dwLength 0: the whole directory is slack
    assert table.slack == size and not table.slack_nonzero and table.entries == ()
    assert any("dwLength 0" in text for text in table.problems)
    del zeros
    entry = bytearray(8 + 8 + size)
    struct.pack_into("<IHH", entry, 8, 8 + size, 0x200, 2)
    entry[16:18] = b"\x30\x00"  # a 2-byte DER SEQUENCE followed by 64 MiB
    (item,) = parse_certificates(ByteReader(entry), 8, 8 + size).entries
    assert item.der_length == 2 and item.trailing == size - 2 and not item.trailing_nonzero
    entry[-1] = 1
    (item,) = parse_certificates(ByteReader(entry), 8, 8 + size).entries
    assert item.trailing == size - 2 and item.trailing_nonzero
    if os.environ.get("PE_TRIAGE_PERF"):
        assert time.perf_counter() - started < 30.0  # algorithmic bound only
