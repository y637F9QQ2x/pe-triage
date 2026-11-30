"""Comment lines that PE Triage writes into a binary, and how they are merged with existing comments.

PE Triage only ever adds, replaces or removes lines that start with
:data:`COMMENT_PREFIX`; every other line of an existing comment is kept.
"""

from __future__ import annotations

from typing import List, Sequence, Union

from .render import summary_line
from .report import TriageReport

__all__ = [
    "COMMENT_PREFIX",
    "MAX_COMMENT_LINE",
    "merge_comment",
    "strip_comment",
    "entry_point_comment",
    "tls_callback_comment",
    "entry_target_comment",
    "tls_callback_name",
]

COMMENT_PREFIX = "[PE Triage]"
#: Longest comment line written.
MAX_COMMENT_LINE = 512


def _own(line: str) -> bool:
    return line.lstrip().startswith(COMMENT_PREFIX)


def _clean_line(line: str) -> str:
    text = str(line).replace("\r", " ").replace("\n", " ")
    if not text.startswith(COMMENT_PREFIX):
        text = f"{COMMENT_PREFIX} {text}"
    if len(text) > MAX_COMMENT_LINE:
        text = text[:MAX_COMMENT_LINE - 3] + "..."
    return text


def merge_comment(existing: str, lines: Union[str, Sequence[str]]) -> str:
    """``existing`` with its PE Triage lines replaced by ``lines`` (appended after the other lines).

    ``lines`` is one line or a sequence of lines; each is prefixed with
    :data:`COMMENT_PREFIX` when needed, flattened to a single line and cut to
    :data:`MAX_COMMENT_LINE` characters.
    """
    kept: List[str] = [item for item in (existing or "").splitlines() if not _own(item)]
    new_lines = [lines] if isinstance(lines, str) else list(lines)
    return "\n".join(kept + [_clean_line(line) for line in new_lines])


def strip_comment(existing: str) -> str:
    """``existing`` without its PE Triage lines ("" when nothing else is left)."""
    return "\n".join(item for item in (existing or "").splitlines() if not _own(item))


def entry_point_comment(report: TriageReport) -> str:
    """``[PE Triage] entry point; anomaly score N/100; packer: ...`` (see :func:`summary_line`)."""
    return f"{COMMENT_PREFIX} entry point; {summary_line(report)}"


def entry_target_comment(report: TriageReport) -> str:
    """Comment for the code the entry point jumps to."""
    kinds = ", ".join(kind for _, kind in report.entry_hops)
    return f"{COMMENT_PREFIX} the entry point jumps here ({kinds})"


def tls_callback_comment(index: int, total: int) -> str:
    """Comment for TLS callback ``index`` (0-based, the number in :func:`tls_callback_name`)."""
    return f"{COMMENT_PREFIX} TLS callback {index} ({index + 1} of {total}), runs before the entry point"


def tls_callback_name(index: int) -> str:
    """Name given to a TLS callback function that has no symbol yet (0-based, as in the report)."""
    return f"tls_callback_{index}"
