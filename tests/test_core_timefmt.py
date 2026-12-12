from __future__ import annotations

import pytest

from pe_triage.core.timefmt import format_date, format_timestamp


@pytest.mark.parametrize(
    "stamp, text, date",
    [
        (0, "0x0 (1970-01-01 00:00:00 UTC)", "1970-01-01"),
        (0x5F3E9A1C, "0x5f3e9a1c (2020-08-20 15:43:24 UTC)", "2020-08-20"),
        (725846400, "0x2b438980 (1993-01-01 00:00:00 UTC)", "1993-01-01"),  # the PE epoch of the anomaly checks
        (0x2A425E19, "0x2a425e19 (1992-06-19 22:22:17 UTC)", "1992-06-19"),
        (0xFFFFFFFF, "0xffffffff (2106-02-07 06:28:15 UTC)", "2106-02-07"),  # the largest COFF timestamp
    ],
)
def test_known_timestamps(stamp, text, date):
    assert format_timestamp(stamp) == text
    assert format_date(stamp) == date


def test_values_outside_the_datetime_range_show_only_the_number():
    assert format_timestamp(10 ** 18) == "0xde0b6b3a7640000"
    assert format_date(10 ** 18) == "0xde0b6b3a7640000"
    assert format_timestamp(-(10 ** 18)) == "-0xde0b6b3a7640000"


def test_formatting_does_not_depend_on_the_local_time_zone(monkeypatch):
    monkeypatch.setenv("TZ", "Asia/Tokyo")
    assert format_timestamp(0) == "0x0 (1970-01-01 00:00:00 UTC)"
