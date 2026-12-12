from __future__ import annotations

from dataclasses import replace

from pe_triage.core.annotate import (
    COMMENT_PREFIX,
    MAX_COMMENT_LINE,
    entry_point_comment,
    entry_target_comment,
    merge_comment,
    strip_comment,
    tls_callback_comment,
    tls_callback_name,
)
from pe_triage.core.report import TriageReport
from pe_triage.core.signatures import Detection

REPORT = TriageReport("a.exe", 1, "", "", "", score=45,
                      detections=(Detection("UPX", 0.95, ("stub",), "packer"),))


def test_merge_keeps_user_lines_and_replaces_its_own():
    assert merge_comment("", "entry") == f"{COMMENT_PREFIX} entry"
    assert merge_comment(None, f"{COMMENT_PREFIX} x") == f"{COMMENT_PREFIX} x"  # type: ignore[arg-type]
    existing = f"user note\n{COMMENT_PREFIX} old line\n  {COMMENT_PREFIX} indented old line\nmore user text"
    merged = merge_comment(existing, ["first", f"{COMMENT_PREFIX} second"])
    assert merged.splitlines() == ["user note", "more user text", f"{COMMENT_PREFIX} first", f"{COMMENT_PREFIX} second"]
    assert merge_comment(merged, "again").splitlines() == ["user note", "more user text", f"{COMMENT_PREFIX} again"]


def test_lines_are_flattened_and_cut():
    assert merge_comment("", "a\r\nb\nc") == f"{COMMENT_PREFIX} a  b c"
    long = merge_comment("", "x" * 2000)
    assert len(long) == MAX_COMMENT_LINE and long.endswith("...")


def test_strip_removes_only_its_own_lines():
    assert strip_comment(f"keep\n{COMMENT_PREFIX} drop") == "keep"
    assert strip_comment(f"{COMMENT_PREFIX} drop") == ""
    assert strip_comment("") == "" and strip_comment(None) == ""  # type: ignore[arg-type]


def test_comment_builders():
    assert entry_point_comment(REPORT) == f"{COMMENT_PREFIX} entry point; anomaly score 45/100; packer: UPX (0.95)"
    jumping = replace(REPORT, entry_hops=((0x2000, "jmp rel32"), (0x3000, "push; ret")))
    assert entry_target_comment(jumping) == f"{COMMENT_PREFIX} the entry point jumps here (jmp rel32, push; ret)"
    assert tls_callback_comment(0, 2) == f"{COMMENT_PREFIX} TLS callback 0 (1 of 2), runs before the entry point"
    assert tls_callback_name(3) == "tls_callback_3"
