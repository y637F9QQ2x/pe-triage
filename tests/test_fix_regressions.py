"""Regression tests for the confirmed review findings on the reviewed improvements.

Folder triage reports what a limit left incomplete; a media magic alone does
not name a resource's format; the export cap is not documented as a reachable
trigger; a parser cap notice survives a full warning list; and folders that
cannot be read after the file limit are not listed as skipped.
"""

from __future__ import annotations

import csv
import dataclasses
import io
import json
import os
import random
import struct

import pytest

import binaryninja as bn
from noise import noise as make_noise
from media_samples import gif as _gif, id3 as _id3, mof as _mof, ogg as _ogg, png as _png, riff as _riff
from media_samples import samples as _samples
from pe_builder import PEBuilder
from pe_triage.core import overlay as overlay_module
from pe_triage.core import pe_parser as parser_module
from pe_triage.core import signatures as signatures_module
from pe_triage.core.anomalies import score_anomalies
from pe_triage.core.batch import BatchResult, batch_to_csv, batch_to_dict, batch_to_markdown, batch_to_text
from pe_triage.core.overlay import MEDIA_MAGICS, media_format
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.render import limit_messages
from pe_triage.core.report import triage

NOW = 1_800_000_000
README = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "README.md")


@pytest.fixture
def batch_env(plugin_env, monkeypatch):
    monkeypatch.setattr(plugin_env._BatchHistory, "latest", None)  # restored afterwards: no leak into later tests
    return plugin_env


# -- media formats: the structure must agree, not only the magic ----------------------------------------

def test_structured_media_is_named():
    samples = _samples(make_noise(101, 900))
    assert set(samples) == {name for _, _, _, name in MEDIA_MAGICS}
    for name, sample in samples.items():
        assert media_format(sample, 0, len(sample)) == name, name
        framed = b"\x00" * 5 + sample + b"\x11" * 9
        assert media_format(framed, 5, len(sample)) == name, name  # only the resource's own span counts


def test_a_media_magic_followed_by_random_bytes_is_not_named():
    noise = make_noise(102, 8192)
    for magic, second_at, second, name in MEDIA_MAGICS:
        head = bytearray(magic + noise[:16])
        if second_at >= 0:
            head[second_at:second_at + len(second)] = second
        payload = bytes(head) + noise[16:]
        assert media_format(payload, 0, len(payload)) == "", name


def test_media_format_fuzz():
    rng = random.Random(2027)
    seeds = list(_samples(make_noise(105, 300)).values())
    names = {name for _, _, _, name in MEDIA_MAGICS} | {""}
    for _ in range(2400):
        mutated = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 4)):
            choice = rng.random()
            if choice < 0.5:
                position = rng.randrange(len(mutated))
                mutated[position] ^= 1 << rng.randrange(8)
            elif choice < 0.7:
                if len(mutated) > 1:
                    del mutated[rng.randrange(1, len(mutated)):]
            else:  # an inflated length or size field near the start
                field = rng.randrange(0, min(len(mutated), 28))
                mutated[field:field + 4] = struct.pack("<I", rng.choice((0, 1, 0x7FFFFFFF, 0xFFFFFFFF,
                                                                         rng.getrandbits(32))))
        data = bytes(mutated)
        size = rng.choice((len(data), len(data) + rng.randrange(1, 64), max(0, len(data) - rng.randrange(1, 8))))
        assert media_format(data, 0, size) in names


def test_an_encrypted_payload_with_a_media_prefix_stays_a_high_entropy_resource():
    noise = make_noise(103, 8192)
    for prefix in (b"ID3\x03\x00\x00", b"\xff\xd8\xff\xe0", b"\x89PNG\r\n\x1a\n"):
        data = PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])],
                         resources=[("BLOB", 1, 0, prefix + noise)]).build().bytes()
        found = score_anomalies(parse_pe(data), data, now=NOW)
        names = [item.name for item in found]
        assert "high_entropy_resource" in names and "compressed_media_resource" not in names, prefix
        assert [item.kind for item in triage(data, now=NOW).resources] == ["high entropy"]


def test_media_structure_edge_cases(monkeypatch):
    body = make_noise(104, 600)
    gif = _gif(body)
    local = _gif(body, local_table=True, extension=False)
    assert media_format(local, 0, len(local)) == "GIF image"
    assert media_format(gif[:-1], 0, len(gif) - 1) == ""  # no trailer
    no_image = gif[:13 + 6] + b"\x3b"
    assert media_format(no_image, 0, len(no_image)) == ""
    descriptor = gif.index(b"\x2c", 13 + 6)
    assert media_format(gif[:descriptor + 5], 0, descriptor + 5) == ""  # cut inside the image descriptor
    assert media_format(gif[:descriptor] + b"\x99", 0, descriptor + 1) == ""  # an unknown block
    assert media_format(gif[:12], 0, 12) == ""
    monkeypatch.setattr(overlay_module, "MAX_GIF_BLOCKS", 3)
    assert media_format(gif, 0, len(gif)) == ""  # too many blocks: not named
    monkeypatch.undo()
    padded = _png(body) + bytes(7)
    assert media_format(padded, 0, len(padded)) == "PNG image"  # NUL padding after IEND
    padded = _png(body) + bytes(8)
    assert media_format(padded, 0, len(padded)) == ""
    assert media_format(_png(b"")[:40], 0, 40) == ""
    riff = _riff(b"AVI ", body)
    aligned = riff + b"\x5a" * (-len(riff) % 0x200)  # older resource compilers round the size up to 512
    assert len(aligned) % 0x200 == 0 and media_format(aligned, 0, len(aligned)) == "AVI video"
    assert media_format(aligned + bytes(0x200), 0, len(aligned) + 0x200) == ""
    assert media_format(riff[:-1], 0, len(riff) - 1) == ""  # shorter than its length field says
    assert media_format(_mof(body)[:15], 0, 15) == ""
    other_kind = b"FOMB" + struct.pack("<III", 2, len(body), 0) + body
    assert media_format(other_kind, 0, len(other_kind)) == ""
    for sample in (_ogg(body, flags=0), _ogg(body, version=1), _ogg(body)[:30]):
        assert media_format(sample, 0, len(sample)) == ""
    broken = bytearray(_ogg(body))
    broken[40] ^= 1
    assert media_format(bytes(broken), 0, len(broken)) == ""  # the page CRC no longer matches
    few = _ogg(body)[:27] + b"\x05"  # five segments declared, one present
    assert media_format(few, 0, len(few)) == ""
    for sample in (_id3(body, version=4, flags=0x10), _id3(body, padding=100)):
        assert media_format(sample, 0, len(sample)) == "MP3 audio (ID3 tag)"
    for sample in (_id3(body, version=5), b"ID3\x03\x00\x00\x80\x00\x00\x00" + body, _id3(b"")[:-4]):
        assert media_format(sample, 0, len(sample)) == ""


# -- folder triage reports the limits of each file ---------------------------------------------------------

def _limited_report(name: str = "a.exe"):
    data = PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])]).build().bytes()
    report = triage(data, name, now=NOW)
    return dataclasses.replace(report, user_content_unchecked=3, imports_truncated=True)


def test_batch_exports_carry_the_limit_notes():
    limited = _limited_report()
    clean = triage(PEBuilder().build().bytes(), "b.exe", now=NOW)
    notes = limit_messages(limited)
    assert any("3 user content signature(s) were not checked" in note for note in notes)
    assert any(note.startswith("The imphash is incomplete") for note in notes)
    result = BatchResult("C:/x", rows=(("a.exe", limited), ("b.exe", clean)))
    status = result.status()
    assert "1 file(s) had user content signatures left unchecked" in status
    assert "1 file(s) were triaged only in part" in status
    markdown = batch_to_markdown(result)
    assert "Notes (a limit of PE Triage was reached):" in markdown and "3 user content signature" in markdown
    text = batch_to_text(result)
    assert "      note: 3 user content signature(s) were not checked" in text
    rows = {row[1]: row for row in csv.reader(io.StringIO(batch_to_csv(result)))}
    assert rows["a.exe"][2].startswith("ok; 3 user content signature(s) were not checked")
    assert rows["b.exe"][2] == "ok"
    files = {item["path"]: item for item in json.loads(json.dumps(batch_to_dict(result)))["files"]}
    assert files["a.exe"]["user_content_unchecked"] == 3 and files["a.exe"]["imports_truncated"] is True
    assert files["a.exe"]["notes"] == notes
    assert files["b.exe"]["notes"] == [] and files["b.exe"]["user_content_unchecked"] == 0
    plain = BatchResult("C:/x", rows=(("b.exe", clean),))
    assert "Notes" not in batch_to_markdown(plain) and "in part" not in plain.status()


def test_folder_triage_logs_and_exports_an_exhausted_content_budget(batch_env, tmp_path, monkeypatch):
    sample = PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])]).build().bytes()
    (tmp_path / "a.exe").write_bytes(sample)
    signatures = tmp_path / "sigs.json"
    signatures.write_text(json.dumps({"signatures": [{"name": "S0", "content": "MARKER-ONE"},
                                                     {"name": "S1", "content": "MISSING"}]}), encoding="utf-8")
    bn.Settings().set_string("pe_triage.signatureFile", str(signatures))
    monkeypatch.setattr(signatures_module, "CONTENT_SEARCH_BUDGET", 1)
    task = batch_env.BatchTask(object(), str(tmp_path), batch_env.read_config(), show=False)
    task.start()
    (relative, report), = task.rows
    assert relative == "a.exe" and report.user_content_unchecked >= 1
    warned = [text for level, text, _ in bn.LOG if level == "warn"]
    assert any(text.startswith("a.exe: ") and "user content signature(s) were not checked" in text for text in warned)
    assert "had user content signatures left unchecked" in task.result.status()
    assert "user content signature(s) were not checked" in task.render()[1]
    entry = batch_to_dict(task.result)["files"][0]
    assert entry["user_content_unchecked"] == report.user_content_unchecked and entry["notes"]
    assert "ok; " in batch_to_csv(task.result)


# -- the export cap is not a documented parser_limit_reached trigger --------------------------------------

def test_the_readme_does_not_list_an_unreachable_export_cap():
    with open(README, encoding="utf-8") as handle:
        row = next(line for line in handle if line.startswith("| `parser_limit_reached` |"))
    assert "exports" not in row


# -- a parser cap notice survives a full warning list -------------------------------------------------------

def test_a_cap_notice_after_many_warnings_is_still_a_limit(monkeypatch):
    warnings = parser_module._Warnings()
    for index in range(parser_module.MAX_WARNINGS + 3):
        warnings.add(f"damage {index}")
    warnings.limit("cap")
    warnings.limit("cap")
    assert warnings.limits == ["cap"] and "cap" not in warnings.items
    assert warnings.dropped == 3  # the cap notice is not counted as a suppressed (damage) warning
    data = PEBuilder(imports=[("A.dll", ["a", "b", "c"])]).build().bytes()
    monkeypatch.setattr(parser_module, "MAX_IMPORTED_FUNCTIONS", 2)
    monkeypatch.setattr(parser_module, "MAX_WARNINGS", 0)  # every earlier slot is already taken
    info = parse_pe(data)
    assert info.imports_truncated and info.limits and not any("suppressed" in text for text in info.warnings)
    found = score_anomalies(info, data, now=NOW)
    assert any(item.name == "parser_limit_reached" for item in found)
    assert not any(item.name == "malformed_structure" for item in found)


# -- folders beyond the file limit are not listed as unreadable ---------------------------------------------

def test_unreadable_folders_after_the_file_limit_are_not_skipped(batch_env, tmp_path, monkeypatch):
    for index in range(3):
        (tmp_path / f"{index}.exe").write_bytes(PEBuilder().build().bytes())
    (tmp_path / "zsub").mkdir()
    (tmp_path / "zsub" / "x.txt").write_bytes(b"text")
    real_walk = os.walk

    def walk(top, onerror=None, **kwargs):
        for step, item in enumerate(real_walk(top, onerror=onerror, **kwargs)):
            if step == 1 and onerror is not None:  # a folder fails while the rest is only counted
                onerror(PermissionError(13, "Permission denied", os.path.join(str(top), "locked")))
            yield item

    monkeypatch.setattr(batch_env.os, "walk", walk)
    monkeypatch.setattr(batch_env, "MAX_BATCH_FILES", 2)
    task = batch_env.BatchTask(object(), str(tmp_path), batch_env.read_config(), show=False)
    task.start()
    assert [reason.split(":")[0] for _, reason in task.skipped] == ["not examined"]
    assert task.not_examined == 1


@pytest.mark.parametrize("limit", [1, 100])
def test_unreadable_folders_before_the_limit_are_still_listed(batch_env, tmp_path, monkeypatch, limit):
    (tmp_path / "a.exe").write_bytes(PEBuilder().build().bytes())
    (tmp_path / "b.exe").write_bytes(PEBuilder().build().bytes())
    real_walk = os.walk

    def walk(top, onerror=None, **kwargs):
        if onerror is not None:
            onerror(PermissionError(13, "Permission denied", os.path.join(str(top), "locked")))
        yield from real_walk(top, onerror=onerror, **kwargs)

    monkeypatch.setattr(batch_env.os, "walk", walk)
    monkeypatch.setattr(batch_env, "MAX_BATCH_FILES", limit)
    task = batch_env.BatchTask(object(), str(tmp_path), batch_env.read_config(), show=False)
    task.start()
    assert ("locked", "folder not read: Permission denied") in task.skipped
