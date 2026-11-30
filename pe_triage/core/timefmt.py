"""Formatting of COFF timestamps (seconds since 1970-01-01 UTC) without touching the OS clock or time zone."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

__all__ = ["format_timestamp", "format_date"]

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def format_timestamp(stamp: int) -> str:
    """``0x5f3e9a1c (2020-08-20 15:43:24 UTC)``; values outside the datetime range show only the number."""
    try:
        moment = _EPOCH + timedelta(seconds=int(stamp))
    except (OverflowError, ValueError):
        return f"{stamp:#x}"
    return f"{stamp:#x} ({moment.strftime('%Y-%m-%d %H:%M:%S')} UTC)"


def format_date(stamp: int) -> str:
    """``2021-05-01`` for a timestamp; the number for values outside the datetime range."""
    try:
        moment = _EPOCH + timedelta(seconds=int(stamp))
    except (OverflowError, ValueError):
        return f"{stamp:#x}"
    return moment.strftime("%Y-%m-%d")
