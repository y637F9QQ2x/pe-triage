"""A new triage run replaces the comments and tags of the previous run."""

from __future__ import annotations

import binaryninja as bn
from noise import noise
from pe_builder import SCN_RWX, PEBuilder, SectionSpec
from pe_triage import bn_adapter as adapter
from pe_triage.core.annotate import COMMENT_PREFIX
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.serialize import TriageState

NOW = 1_800_000_000
# about 7.8 bits per byte: high entropy at a threshold of 7.0, not at 8.0
RANDOM = noise(16, 0x400)


def _views(data: bytes):
    info = parse_pe(data)
    raw = bn.BinaryView(data, start=0, view_type="Raw", filename=r"C:\samples\sample.exe")
    pe = bn.BinaryView(bytes(info.optional_header.size_of_image), start=info.image_base, view_type="PE",
                       parent_view=raw, image_base=info.image_base)
    return raw, pe


def _packed() -> bytes:
    return PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])],
                     sections=[SectionSpec(b".text", b"\xc3" * 16), SectionSpec(b".pack", RANDOM, SCN_RWX)]).build().bytes()


def _pack_address(report) -> int:
    section = next(item for item in report.sections if item.name == ".pack")
    return report.image_base + section.virtual_address


def test_a_higher_threshold_removes_the_stale_section_tag():
    _, pe = _views(_packed())
    first, applied = adapter.run_triage(pe, now=NOW, entropy_threshold=7.0)
    address = _pack_address(first)
    assert address in applied.tags
    assert pe.get_tags_at(address)[0].data.startswith("section .pack has entropy 7.")
    second, again = adapter.run_triage(pe, now=NOW, entropy_threshold=8.0)
    assert second.score < first.score
    assert pe.get_tags_at(address) == [] and again.removed_tags == [address]
    state = adapter.load_state(pe)
    assert address not in state.tags and set(state.tags) == set(again.tags)
    # every remaining PE Triage tag is one the stored report explains
    tagged = {item for item, tags in pe.tags.items() if any(tag.type.name == adapter.TAG_TYPE for tag in tags)}
    assert tagged == set(state.tags)
    assert "removed" in again.summary()


def test_disabling_comments_and_tags_removes_them_on_the_next_run():
    _, pe = _views(_packed())
    report, applied = adapter.run_triage(pe, now=NOW)
    entry = applied.comments[0]
    pe.set_comment_at(entry, "my note\n" + pe.get_comment_at(entry))
    _, again = adapter.run_triage(pe, adapter.AnnotateOptions(comments=False, tags=False), now=NOW)
    assert pe.get_comment_at(entry) == "my note"  # the user's text stays
    assert all(not tags for tags in pe.tags.values())
    assert sorted(again.removed_comments) == sorted(applied.comments)
    assert sorted(again.removed_tags) == sorted(applied.tags)
    state = adapter.load_state(pe)
    assert state.comments == () and state.tags == ()


def test_addresses_annotated_again_are_not_removed():
    _, pe = _views(_packed())
    _, applied = adapter.run_triage(pe, now=NOW)
    _, again = adapter.run_triage(pe, now=NOW)
    assert again.removed_comments == [] and again.removed_tags == []
    assert sorted(again.comments) == sorted(applied.comments)
    assert all(len(tags) == 1 for tags in pe.tags.values() if tags)
    assert "removed" not in again.summary()


def test_a_failed_parse_on_rerun_still_removes_the_previous_annotations():
    data = _packed()
    _, pe = _views(data)
    _, applied = adapter.run_triage(pe, now=NOW)
    previous = adapter.load_state(pe)
    broken = adapter.triage(b"MZ" + b"\x00" * 10, now=NOW)
    result = adapter.apply_report(pe, broken, previous=previous)
    assert not broken.ok and sorted(result.removed_comments) == sorted(applied.comments)
    assert all(COMMENT_PREFIX not in pe.get_comment_at(address) for address in applied.comments)
    assert all(not pe.get_tags_at(address) for address in applied.tags)


def test_views_without_tag_removal_still_clean_comments(monkeypatch):
    _, pe = _views(_packed())
    report, applied = adapter.run_triage(pe, now=NOW)
    state = TriageState(report, tuple(applied.comments), (), (), tuple(applied.tags))
    monkeypatch.setattr(pe, "remove_user_data_tags_of_type", None)
    result = adapter.ApplyResult()
    adapter._remove_stale(pe, state, result)
    assert sorted(result.removed_comments) == sorted(applied.comments) and result.removed_tags == []


def test_no_previous_state_removes_nothing():
    _, pe = _views(_packed())
    pe.set_comment_at(0x401000, f"{COMMENT_PREFIX} written by hand")
    result = adapter.apply_report(pe, adapter.triage(_packed(), now=NOW))
    assert result.removed_comments == [] and result.removed_tags == []
