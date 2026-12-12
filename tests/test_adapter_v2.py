"""Tags, stored-state details, view context and user signature loading in the Binary Ninja glue."""

from __future__ import annotations

import json
import random
import struct

import binaryninja as bn
from noise import noise
from pe_builder import SCN_RWX, PEBuilder, SectionSpec
from pe_triage import bn_adapter as adapter
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.report import triage
from pe_triage.core.serialize import TriageState, state_to_json

NOW = 1_800_000_000
#: Synthetic stub code (mov eax, 'MYPK'; push eax; ret).
STUB = bytes.fromhex("b84d59504b50c3") + b"\x90" * 16


def _views(data: bytes, base=None):
    info = parse_pe(data)
    raw = bn.BinaryView(data, start=0, view_type="Raw", filename=r"C:\samples\sample.exe")
    start = info.image_base if base is None else base
    pe = bn.BinaryView(bytes(info.optional_header.size_of_image), start=start, view_type="PE", parent_view=raw,
                       image_base=start)
    return raw, pe


def _jumping_image() -> bytes:
    jump = b"\xe9" + struct.pack("<i", 0x2000 - 0x1005)
    # The jump target starts with int3 so the entry chain always ends at .stub (random bytes there could decode as
    # another jmp and move the chain on); the rest is seeded noise so the section is reliably high entropy.
    stub = b"\xcc" + random.Random(0x2000).randbytes(0x3FF)
    return PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])], tls_callbacks=[0x1008],
                     sections=[SectionSpec(b".text", jump + b"\xcc" * 16), SectionSpec(b".stub", stub, SCN_RWX)],
                     resources=[(10, 1, 1033, PEBuilder().build().bytes())]).build().bytes()


def test_tags_mark_every_interesting_place():
    data = _jumping_image()
    report = triage(data, now=NOW)
    _, pe = _views(data)
    result = adapter.apply_report(pe, report)
    base = report.image_base
    texts = {address: [tag.data for tag in tags] for address, tags in pe.tags.items()}
    assert texts[base + 0x1000][0].startswith("entry point; anomaly score")
    assert texts[base + 0x2000] == ["the entry point jumps here"]
    assert texts[base + 0x1008] == ["TLS callback 0 (1 of 1), runs before the entry point"]
    resource = next(item for item in report.resources if item.kind)
    assert texts[base + resource.rva] == ["resource RCDATA/1/1033: PE image"]
    assert sorted(result.tags) == sorted(texts)
    # the jump target also gets a comment
    assert pe.get_comment_at(base + 0x2000) == "[PE Triage] the entry point jumps here (jmp rel32)"
    # running again replaces the tags instead of adding more
    adapter.apply_report(pe, report)
    assert all(len(tags) == 1 for tags in pe.tags.values())


def test_a_large_leading_resource_does_not_hide_a_later_embedded_image():
    """More than 64 MiB of resources before an RCDATA image once used up a scan budget, so the image went unseen."""
    big = bytes(range(256)) * (65 * 4096 + 16)  # a little over 65 MiB, entropy 8.0
    inner = PEBuilder().build().bytes()
    data = PEBuilder(resources=[("BIG", 1, 0, big), (10, 2, 1033, inner), (10, 3, 1033, b"\x01\x02" * 64)]
                     ).build().bytes()
    del big
    report = triage(data, now=NOW)
    assert [entry.label for entry in parse_pe(data).resources.entries][0] == "BIG/1/0"  # walked first
    rows = {(item.type, item.name): item for item in report.resources}
    assert rows[("RCDATA", "2")].kind == "PE image"
    assert rows[("BIG", "1")].kind == "high entropy" and rows[("BIG", "1")].entropy == 8.0
    assert all(item.entropy > 0.0 for item in report.resources)  # no resource is left without its entropy
    detail = next(item.detail for item in report.anomalies if item.name == "embedded_pe_in_resource")
    assert detail == f"resource RCDATA/2/1033 ({len(inner)} bytes) holds a PE image"
    assert "BIG/1/0" in next(item.detail for item in report.anomalies if item.name == "high_entropy_resource")
    _, pe = _views(data)
    adapter.apply_report(pe, report)
    address = report.image_base + rows[("RCDATA", "2")].rva
    assert [tag.data for tag in pe.get_tags_at(address)] == ["resource RCDATA/2/1033: PE image"]


def test_high_entropy_sections_are_tagged_and_other_tags_are_kept():
    data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".pack", noise(61, 0x400), SCN_RWX)]
                     ).build().bytes()
    report = triage(data, now=NOW)
    _, pe = _views(data)
    pe.create_tag_type("Bookmarks", "B")
    pe.add_tag(report.image_base + 0x2000, "Bookmarks", "mine")
    adapter.apply_report(pe, report)
    texts = [tag.data for tag in pe.get_tags_at(report.image_base + 0x2000)]
    assert texts[0] == "mine" and texts[1].startswith("section .pack has entropy")


def test_views_without_tag_support(monkeypatch):
    data = _jumping_image()
    report = triage(data, now=NOW)
    _, pe = _views(data)
    monkeypatch.setattr(pe, "get_tag_type", None)
    assert adapter.apply_report(pe, report).tags == []
    monkeypatch.setattr(pe, "remove_user_data_tags_of_type", None)
    adapter.save_state(pe, TriageState(report, (), (), (), (1,)))
    assert adapter.clear_annotations(pe) == adapter.ClearResult(True, 0, 0)


def test_run_triage_records_symbols_and_tags():
    data = _jumping_image()
    _, pe = _views(data)
    pe.metadata[adapter.STATE_KEY] = state_to_json(TriageState(triage(data, now=NOW), (1,), (2,), (3,), (4,)))
    report, applied = adapter.run_triage(pe, now=NOW)
    state = adapter.load_state(pe)
    assert set(applied.symbols) | {3} == set(state.symbols)  # names stay in the view and stay listed
    assert set(applied.tags) == set(state.tags) and applied.removed_tags == [4]  # stale tags are removed
    assert state.report.tool_version == adapter.__version__
    assert applied.summary().endswith(f"{len(applied.tags)} tag(s) added; PE Triage lines of 0 comment(s) and 1 "
                                      "tag(s) of the previous run removed")


def test_state_presence_and_problems():
    _, pe = _views(PEBuilder().build().bytes())
    assert not adapter.has_state(pe) and not adapter.has_state(None)
    assert adapter.load_state_detail(pe) == (None, None)
    pe.metadata[adapter.STATE_KEY] = 7
    assert adapter.has_state(pe)
    assert adapter.load_state_detail(pe) == (None, "the stored data has an unexpected type")
    pe.metadata[adapter.STATE_KEY] = json.dumps({"format": "pe-triage-state", "version": 99})
    assert "unsupported version 99" in adapter.load_state_detail(pe)[1]
    pe.metadata_error = RuntimeError("closed")
    assert adapter.load_state_detail(pe) == (None, "the database metadata could not be read (closed)")
    assert not adapter.has_state(pe)
    pe.metadata_error = None
    pe.metadata[adapter.STATE_KEY] = "{broken"
    assert adapter.clear_annotations(pe) == adapter.ClearResult(True)  # an unreadable report can still be cleared
    assert adapter.STATE_KEY not in pe.metadata


def test_looks_like_pe():
    raw, pe = _views(PEBuilder().build().bytes())
    assert adapter.looks_like_pe(pe) and adapter.looks_like_pe(raw)
    assert not adapter.looks_like_pe(bn.BinaryView(b"\x7fELF"))
    assert not adapter.looks_like_pe(None) and not adapter.looks_like_pe(object())
    raw.fail_reads = True
    assert not adapter.looks_like_pe(bn.BinaryView(b"", view_type="Raw", parent_view=raw))


def test_view_context_and_the_report_tab():
    data = _jumping_image()
    _, pe = _views(data, base=0x10000000)
    report, applied = adapter.run_triage(pe, now=NOW)
    state = adapter.load_state(pe)
    context = adapter.view_context(pe, state)
    assert context.image_base == 0x10000000
    assert context.names == {0x10001008: "tls_callback_0"}
    assert context.tags == state.tags
    adapter.show_report(pe, report, state)
    title, markdown, plain = pe.reports[-1]
    assert "VA [0x10001000](binaryninja://?expr=0x10001000)" in markdown
    assert "tls\\_callback\\_0" in markdown and "## Annotations applied" in markdown
    assert "Annotations applied: Tags:" in plain
    adapter.show_report(pe, report)  # without a stored state: no annotation list, but view addresses
    assert "Comments: none" in pe.reports[-1][1]
    raw, _ = _views(data)
    assert adapter.view_context(raw, state) is None
    assert adapter.view_context(pe, None).names == {}


def test_view_context_survives_broken_symbol_lookups(monkeypatch):
    data = _jumping_image()
    _, pe = _views(data)
    adapter.run_triage(pe, now=NOW)

    def broken(address, namespace=None):
        raise RuntimeError("no symbols")

    monkeypatch.setattr(pe, "get_symbol_at", broken)
    assert adapter.view_context(pe, adapter.load_state(pe)).names == {}


def test_user_signature_files(tmp_path, monkeypatch):
    assert adapter.load_user_signatures("") == (None, "")
    missing = tmp_path / "missing.txt"
    database, status = adapter.load_user_signatures(str(missing))
    assert database is None and "was not loaded" in status
    good = tmp_path / "userdb.txt"
    good.write_text("[Mine]\nsignature = B8 4D\n[Bad]\nsignature = ZZ\n", encoding="utf-8")
    database, status = adapter.load_user_signatures(str(good))
    assert [item.name for item in database.signatures] == ["Mine"]
    assert status.startswith("1 user signature(s) from userdb.txt (1 skipped")
    assert any("1 skipped" in entry[1] for entry in bn.LOG if entry[0] == "warn")
    again, _ = adapter.load_user_signatures(str(good))
    assert again is database  # cached until the file changes
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    database, status = adapter.load_user_signatures(str(bad))
    assert database is None and "invalid JSON" in status
    monkeypatch.setattr(adapter, "MAX_DATABASE_BYTES", 4)
    database, status = adapter.load_user_signatures(str(tmp_path / "userdb.txt") + " ")
    assert database is not None  # served from the cache (the path is stripped)
    big = tmp_path / "big.txt"
    big.write_text("[A]\nsignature = 01\n", encoding="utf-8")
    database, status = adapter.load_user_signatures(str(big))
    assert database is None and "larger than" in status


def test_run_triage_with_a_signature_file(tmp_path):
    path = tmp_path / "sigs.json"
    path.write_text(json.dumps({"signatures": [{"name": "Stub", "entry": "B8 4D", "category": "packer"}]}),
                    encoding="utf-8")
    data = PEBuilder(sections=[SectionSpec(b".text", STUB)]).build().bytes()
    _, pe = _views(data)
    report, _ = adapter.run_triage(pe, now=NOW, signature_file=str(path))
    assert any(item.name == "Stub" for item in report.detections)
    assert report.user_signatures == "1 user signature(s) from sigs.json"
    report, _ = adapter.run_triage(pe, now=NOW, signature_file=str(tmp_path / "gone.json"))
    assert "was not loaded" in report.user_signatures
