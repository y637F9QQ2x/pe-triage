"""Names of Rich header product ids and the Visual Studio releases behind MSVC build numbers.

Each Rich entry is ``(product id, build, count)``.  The product id names the
tool that produced the objects (C compiler ``Utc*_C``, C++ compiler
``Utc*_CPP``, ``Masm*``, ``Linker*``, ``Cvtres*``, ``Export*``, ``Implib*``,
``AliasObj*``, ...) and its toolset generation; the build is the minor build
number of that tool (``30133`` for MSVC 14.29.30133).  The table follows the
public lists of ``@comp.id`` product ids (from Microsoft's ``prodidTable``),
the build table the public release notes of Visual Studio.  Since Visual
Studio 2015 all toolsets share the 14.00 product ids; their builds tell them
apart.
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import MappingProxyType
from typing import Mapping, Optional, Tuple

__all__ = [
    "PRODUCT_NAMES",
    "product_name",
    "tool_kind",
    "linker_version_of",
    "msvc_release_for_build",
    "toolset_release_date",
]

_OLD_PRODUCTS: Tuple[str, ...] = (
    "Unknown", "Import0", "Linker510", "Cvtomf510", "Linker600", "Cvtomf600", "Cvtres500", "Utc11_Basic",
    "Utc11_C", "Utc12_Basic", "Utc12_C", "Utc12_CPP", "AliasObj60", "VisualBasic60", "Masm613", "Masm710",
    "Linker511", "Cvtomf511", "Masm614", "Linker512", "Cvtomf512", "Utc12_C_Std", "Utc12_CPP_Std",
    "Utc12_C_Book", "Utc12_CPP_Book", "Implib700", "Cvtomf700", "Utc13_Basic", "Utc13_C", "Utc13_CPP",
    "Linker610", "Cvtomf610", "Linker601", "Cvtomf601", "Utc12_1_Basic", "Utc12_1_C", "Utc12_1_CPP",
    "Linker620", "Cvtomf620", "AliasObj70", "Linker621", "Cvtomf621", "Masm615", "Utc13_LTCG_C",
    "Utc13_LTCG_CPP", "Masm620", "ILAsm100", "Utc12_2_Basic", "Utc12_2_C", "Utc12_2_CPP", "Utc12_2_C_Std",
    "Utc12_2_CPP_Std", "Utc12_2_C_Book", "Utc12_2_CPP_Book", "Implib622", "Cvtomf622", "Cvtres501",
    "Utc13_C_Std", "Utc13_CPP_Std", "Cvtpgd1300", "Linker622", "Linker700", "Export622", "Export700",
    "Masm700", "Utc13_POGO_I_C", "Utc13_POGO_I_CPP", "Utc13_POGO_O_C", "Utc13_POGO_O_CPP", "Cvtres700",
    "Cvtres710p", "Linker710p", "Cvtomf710p", "Export710p", "Implib710p", "Masm710p", "Utc1310p_C",
    "Utc1310p_CPP", "Utc1310p_C_Std", "Utc1310p_CPP_Std", "Utc1310p_LTCG_C", "Utc1310p_LTCG_CPP",
    "Utc1310p_POGO_I_C", "Utc1310p_POGO_I_CPP", "Utc1310p_POGO_O_C", "Utc1310p_POGO_O_CPP", "Linker624",
    "Cvtomf624", "Export624", "Implib624", "Linker710", "Cvtomf710", "Export710", "Implib710", "Cvtres710",
    "Utc1310_C", "Utc1310_CPP", "Utc1310_C_Std", "Utc1310_CPP_Std", "Utc1310_LTCG_C", "Utc1310_LTCG_CPP",
    "Utc1310_POGO_I_C", "Utc1310_POGO_I_CPP", "Utc1310_POGO_O_C", "Utc1310_POGO_O_CPP", "AliasObj710",
    "AliasObj710p", "Cvtpgd1310", "Cvtpgd1310p", "Utc1400_C", "Utc1400_CPP", "Utc1400_C_Std",
    "Utc1400_CPP_Std", "Utc1400_LTCG_C", "Utc1400_LTCG_CPP", "Utc1400_POGO_I_C", "Utc1400_POGO_I_CPP",
    "Utc1400_POGO_O_C", "Utc1400_POGO_O_CPP", "Cvtpgd1400", "Linker800", "Cvtomf800", "Export800",
    "Implib800", "Cvtres800", "Masm800", "AliasObj800", "PhoenixPrerelease", "Utc1400_CVTCIL_C",
    "Utc1400_CVTCIL_CPP", "Utc1400_LTCG_MSIL", "Utc1500_C", "Utc1500_CPP", "Utc1500_C_Std",
    "Utc1500_CPP_Std", "Utc1500_CVTCIL_C", "Utc1500_CVTCIL_CPP", "Utc1500_LTCG_C", "Utc1500_LTCG_CPP",
    "Utc1500_LTCG_MSIL", "Utc1500_POGO_I_C", "Utc1500_POGO_I_CPP", "Utc1500_POGO_O_C", "Utc1500_POGO_O_CPP",
    "Cvtpgd1500", "Linker900", "Export900", "Implib900", "Cvtres900", "Masm900", "AliasObj900", "Resource",
    "AliasObj1000", "Cvtpgd1600", "Cvtres1000", "Export1000", "Implib1000", "Linker1000", "Masm1000",
    "Phx1600_C", "Phx1600_CPP", "Phx1600_CVTCIL_C", "Phx1600_CVTCIL_CPP", "Phx1600_LTCG_C",
    "Phx1600_LTCG_CPP", "Phx1600_LTCG_MSIL", "Phx1600_POGO_I_C", "Phx1600_POGO_I_CPP", "Phx1600_POGO_O_C",
    "Phx1600_POGO_O_CPP", "Utc1600_C", "Utc1600_CPP", "Utc1600_CVTCIL_C", "Utc1600_CVTCIL_CPP",
    "Utc1600_LTCG_C", "Utc1600_LTCG_CPP", "Utc1600_LTCG_MSIL", "Utc1600_POGO_I_C", "Utc1600_POGO_I_CPP",
    "Utc1600_POGO_O_C", "Utc1600_POGO_O_CPP",
)
# From product id 0xB5 on, every toolset generation has the same 18 tools in the same order.
_BLOCK: Tuple[str, ...] = (
    "AliasObj{l}", "Cvtpgd{c}", "Cvtres{l}", "Export{l}", "Implib{l}", "Linker{l}", "Masm{l}", "Utc{c}_C",
    "Utc{c}_CPP", "Utc{c}_CVTCIL_C", "Utc{c}_CVTCIL_CPP", "Utc{c}_LTCG_C", "Utc{c}_LTCG_CPP",
    "Utc{c}_LTCG_MSIL", "Utc{c}_POGO_I_C", "Utc{c}_POGO_I_CPP", "Utc{c}_POGO_O_C", "Utc{c}_POGO_O_CPP",
)
# (first product id, linker/tools version, compiler version)
_GENERATIONS: Tuple[Tuple[int, str, str], ...] = (
    (0xB5, "1010", "1610"), (0xC7, "1100", "1700"), (0xD9, "1200", "1800"), (0xEB, "1210", "1810"),
    (0xFD, "1400", "1900"),
)

PRODUCT_NAMES: Mapping[int, str] = MappingProxyType({
    **{index: name for index, name in enumerate(_OLD_PRODUCTS)},
    **{first + slot: template.format(l=linker, c=compiler)
       for first, linker, compiler in _GENERATIONS for slot, template in enumerate(_BLOCK)},
})

# Linker product -> (major, minor) the linker writes into the optional header (None: from the build)
_LINKER_VERSIONS: Mapping[str, Tuple[int, Optional[int]]] = MappingProxyType({
    "Linker510": (5, 10), "Linker511": (5, 11), "Linker512": (5, 12), "Linker600": (6, 0), "Linker601": (6, 1),
    "Linker610": (6, 10), "Linker620": (6, 20), "Linker621": (6, 21), "Linker622": (6, 22), "Linker624": (6, 24),
    "Linker700": (7, 0), "Linker710p": (7, 10), "Linker710": (7, 10), "Linker800": (8, 0), "Linker900": (9, 0),
    "Linker1000": (10, 0), "Linker1010": (10, 10), "Linker1100": (11, 0), "Linker1200": (12, 0),
    "Linker1210": (12, 10), "Linker1400": (14, None),
})

# First build of each MSVC 14.x toolset: (build, minor version, Visual Studio release)
_BUILDS_14: Tuple[Tuple[int, int, str], ...] = (
    (23026, 0, "Visual Studio 2015"), (23506, 0, "Visual Studio 2015 Update 1"),
    (23918, 0, "Visual Studio 2015 Update 2"), (24210, 0, "Visual Studio 2015 Update 3"),
    (25017, 10, "Visual Studio 2017 15.0"), (25506, 11, "Visual Studio 2017 15.3"),
    (25830, 12, "Visual Studio 2017 15.5"), (26128, 13, "Visual Studio 2017 15.6"),
    (26428, 14, "Visual Studio 2017 15.7"), (26726, 15, "Visual Studio 2017 15.8"),
    (27023, 16, "Visual Studio 2017 15.9"), (27508, 20, "Visual Studio 2019 16.0"),
    (27702, 21, "Visual Studio 2019 16.1"), (27905, 22, "Visual Studio 2019 16.2"),
    (28105, 23, "Visual Studio 2019 16.3"), (28314, 24, "Visual Studio 2019 16.4"),
    (28610, 25, "Visual Studio 2019 16.5"), (28805, 26, "Visual Studio 2019 16.6"),
    (29110, 27, "Visual Studio 2019 16.7"), (29333, 28, "Visual Studio 2019 16.8"),
    (29910, 28, "Visual Studio 2019 16.9"), (30037, 29, "Visual Studio 2019 16.10"),
    (30133, 29, "Visual Studio 2019 16.11"), (30705, 30, "Visual Studio 2022 17.0"),
    (31104, 31, "Visual Studio 2022 17.1"), (31328, 32, "Visual Studio 2022 17.2"),
    (31629, 33, "Visual Studio 2022 17.3"), (31933, 34, "Visual Studio 2022 17.4"),
    (32215, 35, "Visual Studio 2022 17.5"), (32532, 36, "Visual Studio 2022 17.6"),
    (32822, 37, "Visual Studio 2022 17.7"), (33130, 38, "Visual Studio 2022 17.8"),
    (33519, 39, "Visual Studio 2022 17.9"), (33808, 40, "Visual Studio 2022 17.10"),
    (34120, 41, "Visual Studio 2022 17.11"), (34433, 42, "Visual Studio 2022 17.12"),
    (34808, 43, "Visual Studio 2022 17.13"), (35207, 44, "Visual Studio 2022 17.14"),
    (35700, -1, "a Visual Studio release newer than 2022"),  # 14.50 and later: the minor version is not known
)
#: Builds above this are not known yet; they are reported without a release name.
_LAST_KNOWN_14_BUILD = 39999

# Builds of the toolsets before Visual Studio 2015 (product generation -> {build: release})
_OLD_BUILDS: Mapping[str, Mapping[int, str]] = MappingProxyType({
    "600": MappingProxyType({8168: "Visual C++ 6.0", 8447: "Visual C++ 6.0 SP5", 8804: "Visual C++ 6.0 SP6"}),
    "700": MappingProxyType({9466: "Visual Studio .NET 2002", 9955: "Visual Studio .NET 2002 SP1"}),
    "710": MappingProxyType({3077: "Visual Studio .NET 2003", 6030: "Visual Studio .NET 2003 SP1"}),
    "800": MappingProxyType({50727: "Visual Studio 2005"}),
    "900": MappingProxyType({21022: "Visual Studio 2008", 30729: "Visual Studio 2008 SP1"}),
    "1000": MappingProxyType({30319: "Visual Studio 2010", 40219: "Visual Studio 2010 SP1"}),
    "1100": MappingProxyType({50727: "Visual Studio 2012", 51106: "Visual Studio 2012 Update 1",
                              60315: "Visual Studio 2012 Update 2", 60610: "Visual Studio 2012 Update 3",
                              61030: "Visual Studio 2012 Update 4"}),
    "1200": MappingProxyType({21005: "Visual Studio 2013", 30501: "Visual Studio 2013 Update 2",
                              30723: "Visual Studio 2013 Update 3", 31101: "Visual Studio 2013 Update 4",
                              40629: "Visual Studio 2013 Update 5"}),
})
_COMPILER_TO_TOOLS: Mapping[str, str] = MappingProxyType({
    "12": "600", "13": "700", "1310": "710", "1310p": "710", "1400": "800", "1500": "900", "1600": "1000",
    "1610": "1010", "1700": "1100", "1800": "1200", "1810": "1210", "1900": "1400",
})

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

_KINDS: Tuple[Tuple[str, str], ...] = (
    ("Utc", "compiler"), ("Phx", "compiler"), ("Linker", "linker"), ("Masm", "assembler"), ("Cvtres", "resources"),
    ("Export", "exports"), ("Implib", "import library"), ("AliasObj", "alias object"), ("Cvtomf", "OMF converter"),
    ("Cvtpgd", "PGO converter"), ("ILAsm", "IL assembler"), ("Import0", "imports"), ("VisualBasic", "Visual Basic"),
    ("Resource", "resources"),
)


def product_name(tool_id: int) -> str:
    """``Utc1900_CPP``, ``Linker1400``, ...; ``Unknown (0x123)`` for ids outside the table."""
    name = PRODUCT_NAMES.get(tool_id)
    return name if name is not None else f"Unknown ({tool_id:#x})"


def tool_kind(tool_id: int) -> str:
    """What the tool is: ``C compiler``, ``C++ compiler``, ``linker``, ``assembler``, ... (``""`` if unknown)."""
    name = PRODUCT_NAMES.get(tool_id, "")
    if tool_id == 0:
        return "unmarked objects"
    for prefix, kind in _KINDS:
        if name.startswith(prefix):
            if kind == "compiler":
                language = "C++" if "_CPP" in name else ("C" if "_C" in name else "Basic")
                flavour = " (LTCG)" if "_LTCG" in name else (" (PGO)" if "_POGO" in name else "")
                flavour = " (CIL)" if "_CVTCIL" in name else flavour
                return f"{language} compiler{flavour}"
            return kind
    return ""


def linker_version_of(tool_id: int, build: int) -> Optional[Tuple[int, Optional[int]]]:
    """``(major, minor)`` the linker with this Rich entry writes (minor None when the build is unknown)."""
    name = PRODUCT_NAMES.get(tool_id, "")
    if name not in _LINKER_VERSIONS:
        return None
    major, minor = _LINKER_VERSIONS[name]
    if minor is None:
        release = _release_14(build)
        return major, (release[0] if release is not None and release[0] >= 0 else None)
    return major, minor


def _release_14(build: int) -> Optional[Tuple[int, str]]:
    if build < _BUILDS_14[0][0] or build > _LAST_KNOWN_14_BUILD:
        return None
    found = None
    for first, minor, release in _BUILDS_14:
        if build >= first:
            found = (minor, release)
    return found


def _generation(name: str) -> str:
    """Tools version of a product name (``1400`` for ``Utc1900_CPP``, ``900`` for ``Linker900``)."""
    digits = ""
    for char in name:
        if char.isdigit() or (digits and char == "p"):
            digits += char
        elif digits:
            break
    if name.startswith(("Utc", "Phx")):
        return _COMPILER_TO_TOOLS.get(digits, "")
    return digits.rstrip("p")


def msvc_release_for_build(tool_id: int, build: int) -> str:
    """The Visual Studio release whose tools carry this product id and build ("" when unknown)."""
    name = PRODUCT_NAMES.get(tool_id, "")
    if not name or tool_id == 0:
        return ""
    generation = _generation(name)
    if generation == "1400":
        release = _release_14(build)
        if release is None:
            return ""
        return f"{release[1]} (MSVC 14.{release[0]:02d}.{build})" if release[0] >= 0 else f"{release[1]} (MSVC 14 build {build})"
    table = _OLD_BUILDS.get(generation)
    if table is None:
        return ""
    return table.get(build, "")


def toolset_release_date(major: int, minor: int) -> Optional[int]:
    """First release (seconds since 1970, UTC) of the Microsoft linker ``major.minor`` (None if unknown)."""
    return _RELEASE_LOOKUP.get((major, minor))
