"""Release dates of Microsoft linker versions.

``MajorLinkerVersion.MinorLinkerVersion`` in the optional header names the
linker that wrote the image (14.29 for MSVC 14.29, Visual Studio 2019 16.10
and 16.11).  The table follows Microsoft's public Visual Studio release
history and the MSVC version numbers in Microsoft's documentation; it is used
to spot COFF timestamps that are older than the linker that wrote them.
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import MappingProxyType
from typing import Mapping, Optional, Tuple

__all__ = ["toolset_release_date"]

# First release date (UTC) of each linker version, used to spot timestamps older than the toolset
_RELEASES: Tuple[Tuple[Tuple[int, int], Tuple[int, int, int]], ...] = (
    ((6, 0), (1998, 6, 1)), ((7, 0), (2002, 2, 1)), ((7, 10), (2003, 4, 1)), ((8, 0), (2005, 11, 1)),
    ((9, 0), (2007, 11, 1)), ((10, 0), (2010, 4, 1)), ((11, 0), (2012, 9, 1)), ((12, 0), (2013, 10, 1)),
    ((14, 0), (2015, 7, 1)), ((14, 10), (2017, 3, 1)), ((14, 11), (2017, 8, 1)), ((14, 12), (2017, 12, 1)),
    ((14, 13), (2018, 3, 1)), ((14, 14), (2018, 5, 1)), ((14, 15), (2018, 8, 1)), ((14, 16), (2018, 11, 1)),
    ((14, 20), (2019, 4, 1)), ((14, 21), (2019, 5, 1)), ((14, 22), (2019, 7, 1)), ((14, 23), (2019, 9, 1)),
    ((14, 24), (2019, 12, 1)), ((14, 25), (2020, 3, 1)), ((14, 26), (2020, 5, 1)), ((14, 27), (2020, 8, 1)),
    ((14, 28), (2020, 11, 1)), ((14, 29), (2021, 5, 1)), ((14, 30), (2021, 11, 1)), ((14, 31), (2022, 2, 1)),
    ((14, 32), (2022, 5, 1)), ((14, 33), (2022, 8, 1)), ((14, 34), (2022, 11, 1)), ((14, 35), (2023, 2, 1)),
    ((14, 36), (2023, 5, 1)), ((14, 37), (2023, 8, 1)), ((14, 38), (2023, 11, 1)), ((14, 39), (2024, 2, 1)),
    ((14, 40), (2024, 5, 1)), ((14, 41), (2024, 8, 1)), ((14, 42), (2024, 11, 1)), ((14, 43), (2025, 2, 1)),
    ((14, 44), (2025, 5, 1)), ((14, 50), (2025, 11, 1)),
)
_RELEASE_LOOKUP: Mapping[Tuple[int, int], int] = MappingProxyType({
    version: int(datetime(*date, tzinfo=timezone.utc).timestamp()) for version, date in _RELEASES
})


def toolset_release_date(major: int, minor: int) -> Optional[int]:
    """First release (seconds since 1970, UTC) of the Microsoft linker ``major.minor`` (None if unknown)."""
    return _RELEASE_LOOKUP.get((major, minor))
