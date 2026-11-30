from __future__ import annotations

import pytest

from pe_triage.core.richdb import (
    PRODUCT_NAMES,
    linker_version_of,
    msvc_release_for_build,
    product_name,
    tool_kind,
    toolset_release_date,
)


def test_product_table_is_complete_and_regular():
    assert len(PRODUCT_NAMES) == 0x10F
    assert all(index in PRODUCT_NAMES for index in range(0x10F))
    # every generation from 0xB5 on has the same 18 tools
    assert PRODUCT_NAMES[0xFD] == "AliasObj1400" and PRODUCT_NAMES[0x10E] == "Utc1900_POGO_O_CPP"
    assert PRODUCT_NAMES[0xDE] == "Linker1200" and PRODUCT_NAMES[0xE0] == "Utc1800_C"
    assert PRODUCT_NAMES[0x9D] == "Linker1000" and PRODUCT_NAMES[0xAB] == "Utc1600_CPP"
    assert PRODUCT_NAMES[0x93] == "Implib900" and PRODUCT_NAMES[0x91] == "Linker900"


@pytest.mark.parametrize(
    "tool, name, kind",
    [(0x0, "Unknown", "unmarked objects"), (0x1, "Import0", "imports"), (0x102, "Linker1400", "linker"),
     (0x103, "Masm1400", "assembler"), (0x104, "Utc1900_C", "C compiler"), (0x105, "Utc1900_CPP", "C++ compiler"),
     (0x109, "Utc1900_LTCG_CPP", "C++ compiler (LTCG)"), (0x10D, "Utc1900_POGO_O_C", "C compiler (PGO)"),
     (0x107, "Utc1900_CVTCIL_CPP", "C++ compiler (CIL)"), (0xFF, "Cvtres1400", "resources"),
     (0x100, "Export1400", "exports"), (0x101, "Implib1400", "import library"), (0xFD, "AliasObj1400", "alias object"),
     (0x7, "Utc11_Basic", "Basic compiler"), (0x97, "Resource", "resources"), (0x2E, "ILAsm100", "IL assembler"),
     (0x500, "Unknown (0x500)", "")],
)
def test_names_and_kinds(tool, name, kind):
    assert product_name(tool) == name
    assert tool_kind(tool) == kind


@pytest.mark.parametrize(
    "tool, build, release",
    [(0x102, 30133, "Visual Studio 2019 16.11 (MSVC 14.29.30133)"), (0x105, 35207, "Visual Studio 2022 17.14 (MSVC 14.44.35207)"),
     (0x102, 23026, "Visual Studio 2015 (MSVC 14.00.23026)"), (0x102, 27051, "Visual Studio 2017 15.9 (MSVC 14.16.27051)"),
     (0x102, 35717, "a Visual Studio release newer than 2022 (MSVC 14 build 35717)"), (0x102, 12345, ""),
     (0x102, 45000, ""), (0x93, 30729, "Visual Studio 2008 SP1"), (0x91, 21022, "Visual Studio 2008"),
     (0x9D, 40219, "Visual Studio 2010 SP1"), (0xCC, 50727, "Visual Studio 2012"), (0x78, 50727, "Visual Studio 2005"),
     (0xE0, 21005, "Visual Studio 2013"), (0x5A, 3077, "Visual Studio .NET 2003"), (0x47, 6030, "Visual Studio .NET 2003 SP1"),
     (0x04, 8447, "Visual C++ 6.0 SP5"), (0x0B, 8804, "Visual C++ 6.0 SP6"), (0x1D, 9466, "Visual Studio .NET 2002"),
     (0x0, 30133, ""), (0x500, 30133, ""), (0x0E, 8804, "")],
)
def test_releases(tool, build, release):
    assert msvc_release_for_build(tool, build) == release


def test_linker_versions():
    assert linker_version_of(0x102, 30133) == (14, 29)
    assert linker_version_of(0x102, 99999) == (14, None)
    assert linker_version_of(0x102, 36255) == (14, None)  # newer than the table: only the major is known
    assert linker_version_of(0x102, 100) == (14, None)
    assert linker_version_of(0x91, 21022) == (9, 0)
    assert linker_version_of(0x04, 8168) == (6, 0)
    assert linker_version_of(0x105, 30133) is None  # a compiler, not a linker


def test_release_dates():
    assert toolset_release_date(14, 29) == 1619827200  # 2021-05-01
    assert toolset_release_date(6, 0) < toolset_release_date(14, 0)
    assert toolset_release_date(2, 25) is None
