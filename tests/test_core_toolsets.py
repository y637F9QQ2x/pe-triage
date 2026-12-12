from __future__ import annotations

from datetime import datetime, timezone

from pe_triage.core.toolsets import toolset_release_date


def test_release_dates():
    assert toolset_release_date(14, 29) == 1619827200  # 2021-05-01
    assert toolset_release_date(6, 0) < toolset_release_date(14, 0)
    assert toolset_release_date(2, 25) is None
    assert toolset_release_date(14, 51) is None


def test_release_dates_grow_with_the_version():
    from pe_triage.core import toolsets

    versions = [version for version, _ in toolsets._RELEASES]
    assert versions == sorted(versions)
    dates = [toolset_release_date(*version) for version in versions]
    assert dates == sorted(dates)
    assert all(datetime.fromtimestamp(date, timezone.utc).day == 1 for date in dates)
