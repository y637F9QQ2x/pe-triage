"""Regression tests: the media structure checks of one triage are shared and bounded.

Resource entries that point at the same bytes are checked once, every
structure walk spends from one work budget for the whole triage (a span the
budget does not cover stays a high-entropy resource and is reported as a
limit), a long GIF walk polls for cancellation, and the Ogg page CRC is
computed at C level.  Every assertion counts work; none measures time.
"""

from __future__ import annotations

import random
import struct

import pytest

from media_samples import _ogg_crc, gif as _gif, ogg as _ogg
from noise import noise as make_noise
from pe_builder import PEBuilder
from pe_triage.core import overlay as overlay_module
from pe_triage.core.anomalies import score_anomalies
from pe_triage.core.overlay import MAX_MEDIA_CHECK_WORK, MediaChecks, media_format
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.report import triage

NOW = 1_800_000_000


def _ogg_blob(valid_crc: bool) -> bytes:
    """One Ogg page with 255 full segments (about 64 KiB of random bytes), its CRC right or wrong."""
    rng = random.Random(7)
    body = bytes(rng.getrandbits(8) for _ in range(255 * 255))
    page = bytearray(b"OggS" + bytes([0, 2]) + bytes(20) + bytes([255]) + bytes([255] * 255) + body)
    crc = _ogg_crc(bytes(page))
    page[22:26] = struct.pack("<I", crc if valid_crc else crc ^ 1)
    return bytes(page)


def _shared_span_pe(blob: bytes, count: int, sizes=None) -> bytes:
    """A PE with ``count`` RCDATA-like entries whose data entries all point at ``blob`` (``sizes``: their sizes)."""
    small = [bytes([index & 0xFF, index >> 8]) * 2 + b"\x00" * 8 for index in range(count)]  # unique bodies
    resources = [("BLOB", 1, 0, blob)] + [("BLOB", index + 2, 0, small[index]) for index in range(count - 1)]
    data = bytearray(PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])], resources=resources).build().bytes())
    entries = parse_pe(bytes(data)).resources.entries
    first = next(entry for entry in entries if entry.size == len(blob))
    patched = 0
    for entry in entries:
        if entry is first:
            continue
        position = data.find(struct.pack("<II", entry.data_rva, entry.size))
        assert position >= 0
        size = first.size if sizes is None else sizes(patched)
        data[position:position + 8] = struct.pack("<II", first.data_rva, size)
        patched += 1
    assert patched == count - 1
    return bytes(data)


def _count_crcs(monkeypatch):
    calls = []
    original = overlay_module._ogg_page_crc

    def counted(page: bytes) -> int:
        calls.append(len(page))
        return original(page)

    monkeypatch.setattr(overlay_module, "_ogg_page_crc", counted)
    return calls


def test_entries_sharing_one_span_are_checked_once(monkeypatch):
    data = _shared_span_pe(_ogg_blob(valid_crc=False), 1500)
    calls = _count_crcs(monkeypatch)
    checks = MediaChecks()
    found = score_anomalies(parse_pe(data), data, now=NOW, media_checks=checks)
    assert len(calls) == 1 and checks.checks == 1
    names = [item.name for item in found]
    assert "high_entropy_resource" in names and "compressed_media_resource" not in names
    assert not checks.unchecked
    assert not any("media format" in item.detail for item in found if item.name == "parser_limit_reached")
    calls.clear()
    report = triage(data, "x.exe", now=NOW)  # the listing and the anomaly checks share one result store
    assert len(calls) == 1
    assert {resource.kind for resource in report.resources if resource.size == 255 * 256 + 27} == {"high entropy"}


def test_a_valid_shared_ogg_span_is_named_for_every_entry(monkeypatch):
    data = _shared_span_pe(_ogg_blob(valid_crc=True), 300)
    calls = _count_crcs(monkeypatch)
    found = score_anomalies(parse_pe(data), data, now=NOW)
    assert len(calls) == 1
    media = [item for item in found if item.name == "compressed_media_resource"]
    assert media and media[0].detail.startswith("300 RCDATA or custom resource(s)")
    assert "Ogg media" in media[0].detail


def test_distinct_spans_over_one_blob_are_bounded_by_the_work_budget(monkeypatch):
    page = _ogg_blob(valid_crc=False)
    blob = page + make_noise(9, 1024)  # every span below still holds the whole first page
    count = 400
    data = _shared_span_pe(blob, count, sizes=lambda index: len(blob) - 1 - index)  # every span differs
    calls = _count_crcs(monkeypatch)
    page_cost = 1 + len(page) // 64
    checks = MediaChecks(budget=page_cost * 10)
    found = score_anomalies(parse_pe(data), data, now=NOW, media_checks=checks)
    assert len(calls) == 10 and checks.checks == count and checks.remaining < page_cost
    assert len(checks.unchecked) == count - 10
    names = [item.name for item in found]
    assert "high_entropy_resource" in names and "compressed_media_resource" not in names
    limits = [item.detail for item in found if item.name == "parser_limit_reached"]
    assert any(f"{count - 10} high-entropy resource(s) not checked for a media format" in text for text in limits)
    # the default budget is a fixed amount of work for the whole triage, however many spans there are
    calls.clear()
    monkeypatch.setattr(overlay_module, "MAX_MEDIA_CHECK_WORK", page_cost * 25)
    report = triage(data, "x.exe", now=NOW)
    assert len(calls) == 25
    assert any(item.name == "parser_limit_reached" and "media format" in item.detail for item in report.anomalies)
    assert {resource.kind for resource in report.resources} <= {"high entropy", ""}


def test_the_ogg_page_crc_matches_the_specification():
    rng = random.Random(11)
    for size in (0, 1, 27, 300, 4096, 65307):
        page = bytes(rng.getrandbits(8) for _ in range(size))
        assert overlay_module._ogg_page_crc(page) == _ogg_crc(page), size
    sample = _ogg(make_noise(5, 900))
    assert media_format(sample, 0, len(sample)) == "Ogg media"


def _long_gif(extensions: int) -> bytes:
    """A GIF with ``extensions`` empty extension blocks (two walk steps each) before its image."""
    image = _gif(make_noise(6, 40), extension=False)
    screen_end = 13 + 6
    return image[:screen_end] + b"\x21\xfe\x00" * extensions + image[screen_end:]


def test_a_long_gif_walk_spends_its_steps_and_polls():
    sample = _long_gif(5000)
    polls = []
    checks = MediaChecks(poll=lambda: polls.append(1))
    assert media_format(sample, 0, len(sample), checks) == "GIF image"
    walked = MAX_MEDIA_CHECK_WORK - checks.remaining
    assert 10000 <= walked <= 10010  # the unused rest of the last group paid ahead is refunded
    assert len(polls) == walked // overlay_module._GIF_POLL_STEPS
    assert media_format(sample, 0, len(sample), checks) == "GIF image" and checks.checks == 1  # stored


def test_a_gif_walk_beyond_the_budget_is_left_unchecked():
    sample = _long_gif(5000)
    checks = MediaChecks(budget=5000)
    assert media_format(sample, 0, len(sample), checks) == ""
    assert checks.is_unchecked(0, len(sample)) and checks.remaining == 0
    other = _gif(make_noise(8, 40))
    assert media_format(other, 0, len(other), checks) == ""  # nothing left for later spans either
    assert checks.is_unchecked(0, len(other))
    fresh = MediaChecks()
    assert media_format(other, 0, len(other), fresh) == "GIF image" and not fresh.unchecked


def test_a_long_gif_walk_can_be_cancelled():
    class Cancelled(Exception):
        pass

    def cancel() -> None:
        raise Cancelled()

    sample = _long_gif(5000)
    with pytest.raises(Cancelled):
        media_format(sample, 0, len(sample), MediaChecks(poll=cancel))
