from __future__ import annotations

import json
import random

import pytest

from pe_builder import SCN_DATA, SCN_RWX, PEBuilder, SectionSpec
from pe_triage.core import signatures as signatures_module
from pe_triage.core import sigdata
from pe_triage.core.errors import ParseError
from pe_triage.core.patterns import BytePattern
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.userdb import parse_user_database
from pe_triage.core.signatures import (
    CATEGORIES,
    CATEGORY_COMPILER,
    CATEGORY_PACKER,
    CONTENT_MARKERS,
    DELPHI,
    GCC_NAME,
    SECTION_SIGNATURES,
    Detection,
    detect_packer_compiler,
    visual_studio_for_linker,
)


def _detect(data: bytes, with_content: bool = True):
    info = parse_pe(data)
    return detect_packer_compiler(info, data if with_content else None)


def _names(detections):
    return {item.name for item in detections}


def _by_name(detections, name) -> Detection:
    for item in detections:
        if item.name == name:
            return item
    raise AssertionError(f"{name} not detected in {[item.name for item in detections]}")


def test_byte_patterns():
    pattern = BytePattern.parse("4D 59 ?? ?? ?? ?? 50 4b")
    assert pattern.values == (0x4D, 0x59, None, None, None, None, 0x50, 0x4B)
    assert pattern.matches(b"MY\x01\x02\x03\x04PK")
    assert pattern.matches(b"xxMY\x01\x02\x03\x04PK", 2)
    assert not pattern.matches(b"MY\x01\x02\x03\x04P")
    assert not pattern.matches(b"NY\x01\x02\x03\x04PK")
    assert not pattern.matches(b"MY\x01\x02\x03\x04PK", -1)
    for text in ("", "6", "GG", "60 ?", "600"):
        with pytest.raises(ParseError):
            BytePattern.parse(text)


def test_no_built_in_entry_point_byte_signatures():
    # stub byte signatures of packers, protectors and compiler start-up code are not bundled (their usual
    # sources are third-party signature collections); users can load their own through a signature file
    assert not hasattr(sigdata, "ENTRY_SIGNATURES")
    stub = bytes.fromhex("b84d59504b50c3") + b"\x90" * 16  # synthetic: mov eax, 'MYPK'; push eax; ret
    data = PEBuilder(sections=[SectionSpec(b".text", stub)]).build().bytes()
    assert _detect(data) == []
    database = parse_user_database("[My stub]\nsignature = B8 4D 59 ?? ?? 50 C3\nep_only = true\n", "mine.txt")
    found = detect_packer_compiler(parse_pe(data), data, user_signatures=database)
    assert _by_name(found, "My stub").evidence == ("entry point matches a user signature from mine.txt",)


def test_upx_by_its_section_names():
    detections = _detect(PEBuilder(sections=[SectionSpec(b"UPX0", b"", SCN_RWX, virtual_size=0x4000, raw_size=0),
                                             SectionSpec(b"UPX1", b"\xc3" + b"\x00" * 100, SCN_RWX)],
                                   entry=(1, 0)).build().bytes())
    upx = _by_name(detections, "UPX")
    assert upx.category == CATEGORY_PACKER
    # two section names (0.8 each): 1 - 0.2 * 0.2
    assert upx.confidence == pytest.approx(0.96)
    assert upx.evidence == ("section named UPX0", "section named UPX1")


@pytest.mark.parametrize(
    "signature, alias",
    [(signature, alias) for signature in SECTION_SIGNATURES for alias in signature.section_names],
    ids=lambda value: value if isinstance(value, str) else value.name,
)
def test_every_section_signature(signature, alias):
    data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(alias.encode(), b"x", SCN_DATA)]).build().bytes()
    found = _by_name(_detect(data, with_content=False), signature.name)
    assert found.category == signature.category
    assert found.evidence == (f"section named {alias}",)


def test_section_names_match_case_insensitively():
    data = PEBuilder(sections=[SectionSpec(b"upx1", b"\xc3")]).build().bytes()
    assert "UPX" in _names(_detect(data))


def test_only_section_names_with_a_public_source_are_built_in():
    names = {alias for signature in SECTION_SIGNATURES for alias in signature.section_names}
    assert names == {"UPX0", "UPX1", "UPX2", ".ndata", ".wixburn", ".minfo", "._deh"}
    # blank or unprintable names are an anomaly (unusual_section_names), not a detection
    blank = PEBuilder(sections=[SectionSpec(b"        ", b"\xc3"), SectionSpec(b"", b"x", SCN_DATA),
                                SectionSpec(b".rsrc", b"r", SCN_DATA)]).build().bytes()
    assert _detect(blank) == []


def test_dotnet_by_header_and_by_import():
    by_header = _by_name(_detect(PEBuilder(clr=True).build().bytes()), ".NET assembly")
    assert by_header.evidence == ("valid CLR header (runtime 2.5, metadata v4.0.30319, flags ILONLY)",)
    for entry in ("_CorExeMain", "_CorDllMain"):
        found = _by_name(_detect(PEBuilder(clr=True, imports=[("mscoree.dll", [entry])]).build().bytes()),
                         ".NET assembly")
        assert found.evidence == (f"imports mscoree.dll!{entry}", by_header.evidence[0])
        assert found.confidence == pytest.approx(0.99)
        # the import alone (no valid CLR header) is no .NET evidence: native code can import the stub
        assert ".NET assembly" not in _names(_detect(PEBuilder(imports=[("mscoree.dll", [entry])]).build().bytes()))
    assert ".NET assembly" not in _names(_detect(PEBuilder(imports=[("mscoree.dll", ["Other"])]).build().bytes()))


def test_dotnet_skips_linker_heuristics():
    data = PEBuilder(clr=True, linker=(14, 0)).build().bytes()
    assert _names(_detect(data)) == {".NET assembly"}


def test_visual_basic():
    assert "Visual Basic 6" in _names(_detect(PEBuilder(imports=[("MSVBVM60.DLL", ["ThunRTMain"])]).build().bytes()))
    assert "Visual Basic 5" in _names(_detect(PEBuilder(imports=[("msvbvm50.dll", [100])]).build().bytes()))


def test_delphi_evidence():
    data = PEBuilder(
        linker=(2, 25),
        sections=[SectionSpec(b"CODE", b"\xc3"), SectionSpec(b"DATA", b"SysInit\x00", SCN_DATA)],
        imports=[("rtl120.bpl", ["@Sysinit@@InitExe$qqrpv"]), ("borlndmm.dll", ["GetMemory"])],
    ).build().bytes()
    delphi = _by_name(_detect(data), DELPHI)
    assert delphi.category == CATEGORY_COMPILER
    assert delphi.confidence == pytest.approx(0.99)
    assert delphi.evidence == (
        "imports the Borland package rtl120.bpl", "imports SysInit symbols from rtl120.bpl",
        "imports borlndmm.dll (Borland memory manager)", "Delphi unit name SysInit",
    )
    # with Delphi evidence, linker version 2.x is not taken for GNU ld
    assert GCC_NAME not in _names(_detect(data))


def test_linker_two_alone_points_to_gnu_ld():
    data = PEBuilder(linker=(2, 25)).build().bytes()
    gcc = _by_name(_detect(data), GCC_NAME)
    assert gcc.evidence == ("linker version 2.25 (GNU ld)",)
    assert DELPHI not in _names(_detect(data))
    assert DELPHI not in _names(_detect(PEBuilder(timestamp=0x2A425E19).build().bytes()))


def test_gcc_evidence():
    data = PEBuilder(
        linker=(2, 41),
        sections=[SectionSpec(b".text", b"\xc3"),
                  SectionSpec(b".rdata", b"GCC: (GNU) 13.2.0\x00Mingw-w64 runtime failure:\n\x00", SCN_DATA)],
        imports=[("libgcc_s_seh-1.dll", ["__deregister_frame_info"]), ("libwinpthread-1.dll", ["pthread_create"])],
    ).build().bytes()
    gcc = _by_name(_detect(data), GCC_NAME)
    assert len(gcc.evidence) == 5
    assert gcc.confidence == 0.99


def test_llvm_evidence():
    data = PEBuilder(linker=(14, 0)).build().bytes()
    clang = _by_name(_detect(data), "Clang/LLVM")
    assert clang.confidence == pytest.approx(0.5)
    assert "Clang/LLVM" not in _names(_detect(data, with_content=False))
    assert "Clang/LLVM" in _names(_detect(PEBuilder(imports=[("libc++.dll", ["x"])]).build().bytes()))
    with_rich = PEBuilder(linker=(14, 0), rich=[(0x104, 23026, 3)]).build().bytes()
    assert "Clang/LLVM" not in _names(_detect(with_rich))


def test_msvc_evidence():
    data = PEBuilder(linker=(14, 29), rich=[(0x104, 30148, 12)],
                     imports=[("VCRUNTIME140.dll", ["memset"]), ("MSVCP140.dll", ["x"])]).build().bytes()
    msvc = _by_name(_detect(data), "Microsoft Visual C++")
    assert "Rich header present (written by Microsoft link.exe)" in msvc.evidence
    assert "linker version 14.29 (Visual Studio 2019)" in msvc.evidence
    assert "imports VCRUNTIME140.dll (Visual Studio 2015 or later runtime)" in msvc.evidence
    old = PEBuilder(linker=(10, 0), imports=[("MSVCR100.dll", ["exit"])]).build().bytes()
    found = _by_name(_detect(old), "Microsoft Visual C++")
    assert found.evidence == ("imports MSVCR100.dll (Visual Studio 2010 runtime)",)
    # without data the Rich header is not consulted
    assert "Microsoft Visual C++" not in _names(_detect(PEBuilder(rich=[(1, 0, 1)]).build().bytes(), False))


@pytest.mark.parametrize(
    "version, expected",
    [((5, 0), "Visual C++ 5.0"), ((6, 0), "Visual C++ 6.0"), ((7, 10), "Visual Studio .NET 2003"),
     ((8, 0), "Visual Studio 2005"), ((9, 0), "Visual Studio 2008"), ((10, 0), "Visual Studio 2010"),
     ((11, 0), "Visual Studio 2012"), ((12, 0), "Visual Studio 2013"), ((14, 0), "Visual Studio 2015"),
     ((14, 16), "Visual Studio 2017"), ((14, 29), "Visual Studio 2019"), ((14, 30), "Visual Studio 2022"),
     ((14, 44), "Visual Studio 2022"), ((14, 50), "a Visual Studio release newer than 2022"), ((2, 25), None),
     ((48, 0), None)],
)
def test_visual_studio_names(version, expected):
    assert visual_studio_for_linker(*version) == expected


def test_go_markers():
    payload = b"\xff Go build ID: \"abc\"\n \xff" + b"\x00" * 8 + b"runtime.main\x00" + b"\xff Go buildinf:"
    data = PEBuilder(linker=(3, 0), timestamp=0,
                     sections=[SectionSpec(b".text", payload), SectionSpec(b".symtab", b"\x00", SCN_DATA)]).build().bytes()
    go = _by_name(_detect(data), "Go")
    assert len(go.evidence) == 4
    assert "linker version 3.0 (Go linker)" in go.evidence
    assert "Go" not in _names(_detect(PEBuilder(linker=(3, 0)).build().bytes()))


def test_rust_paths():
    good = b"/rustc/" + b"0123456789abcdef" * 2 + b"01234567" + b"/library/core/src/panicking.rs"
    windows = b"\\rustc\\" + b"f" * 40 + b"\\library"
    for marker in (good, windows):
        data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3" + marker)]).build().bytes()
        assert "Rust" in _names(_detect(data))
    for marker in (b"/rustc/" + b"A" * 40 + b"/", b"/rustc/" + b"a" * 39 + b"/", b"/rustc/" + b"a" * 40 + b"x"):
        data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3" + marker)]).build().bytes()
        assert "Rust" not in _names(_detect(data))


@pytest.mark.parametrize("marker", [item for item in CONTENT_MARKERS if not item.headers_only], ids=lambda m: m.description)
def test_content_markers(marker):
    data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b".rdata", marker.needle, SCN_DATA)]).build()
    found = _by_name(_detect(data.bytes()), marker.name)
    assert marker.description in found.evidence
    assert found.category in CATEGORIES


def test_upx_marker_only_counts_in_the_headers():
    built = PEBuilder().build()
    data = bytearray(built.data)
    assert built.section_raw[0] == 0x200
    data[0x1F0:0x1F4] = b"UPX!"  # after the section table, before the first section's data
    assert "UPX" in _names(_detect(bytes(data)))
    late = PEBuilder(sections=[SectionSpec(b".text", b"\xc3" * 0x10 + b"UPX!")]).build()
    late_data = bytearray(late.data)
    late_data[late.section_raw[0] + 0x10:late.section_raw[0] + 0x14] = b"UPX!"
    # the window ends where the first section's raw data starts
    assert "UPX" not in _names(_detect(bytes(late_data)))


def test_installer_and_bundler_cookies_in_the_overlay():
    data = PEBuilder(overlay=b"\x00" * 16 + b"MEI\x0c\x0b\x0a\x0b\x0e" + b"\x00" * 8).build().bytes()
    assert _by_name(_detect(data), "PyInstaller").category == "bundler"
    data = PEBuilder(overlay=b"\x00\x00\x00\x00\xef\xbe\xad\xdeNullsoftInst").build().bytes()
    assert _by_name(_detect(data), "NSIS").category == "installer"


def test_results_are_sorted_and_deterministic():
    data = PEBuilder(clr=True, sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b"UPX1", b"x", SCN_DATA)]).build().bytes()
    detections = _detect(data)
    assert [item.confidence for item in detections] == sorted((item.confidence for item in detections), reverse=True)
    assert detections == _detect(data)
    assert detect_packer_compiler(parse_pe(data), bytearray(data)) == detections
    assert detect_packer_compiler(parse_pe(data), memoryview(data)) == detections


def test_duplicate_evidence_counts_once():
    data = PEBuilder(sections=[SectionSpec(b"UPX0", b"\xc3"), SectionSpec(b"UPX0", b"x", SCN_DATA)]).build().bytes()
    upx = _by_name(_detect(data), "UPX")
    assert upx.evidence == ("section named UPX0",)
    assert upx.confidence == pytest.approx(0.8)


def test_foreign_content_and_linker_two_with_delphi_evidence():
    data = PEBuilder(imports=[("borlndmm.dll", ["GetMemory"])], linker=(2, 30)).build().bytes()
    delphi = _by_name(_detect(data), DELPHI)
    assert all("linker version" not in text for text in delphi.evidence)
    assert GCC_NAME not in _names(_detect(data))
    # content that is not an MZ image (not the buffer the headers came from) is tolerated
    info = parse_pe(data)
    assert detect_packer_compiler(info, b"XX" + data[2:]) == detect_packer_compiler(info, data)


# -- windowed content searches ------------------------------------------------------------------

USER_CONTENT = (b"MYBUNDLE!", b"x" * 40, b"\x00\x01\x02 user marker")
#: Literal needles the content checks search for (besides the markers): the .NET apphost, ConfuserEx, rustc paths
#: and the Go build information.
OTHER_NEEDLES = (signatures_module._DOTNET_BUNDLE, b"ConfuserEx v", b"/rustc/", b"\\rustc\\", b"\xff Go buildinf:")
NEEDLES = tuple(marker.needle for marker in CONTENT_MARKERS) + OTHER_NEEDLES + USER_CONTENT
#: Longest possible matches of the version expressions.
VERSIONS = (
    (signatures_module._ELECTRON_VERSION, signatures_module._ELECTRON_REACH,
     b"Chrome/1234.123456.123456.123456 Electron/1234.123456.123456.123456"),
    (signatures_module._GHC_VERSION, signatures_module._GHC_REACH,
     b"GHC version" + b"\x00" * 16 + b"12.34.1234.1234\x00"),
)


def _span(match):
    return None if match is None else (match.span(), match.groups())


def test_the_reach_constants_cover_the_longest_matches():
    try:
        import re._parser as parser  # Python 3.11 and later
    except ImportError:  # pragma: no cover - Python 3.10
        import sre_parse as parser  # type: ignore[no-redef]
    for pattern, reach, longest in VERSIONS:
        assert reach >= parser.parse(pattern.pattern).getwidth()[1]
        assert len(longest) == reach and pattern.fullmatch(longest)


def test_matches_at_every_window_boundary(monkeypatch):
    window = 64
    monkeypatch.setattr(signatures_module, "SCAN_WINDOW", window)
    find, search = signatures_module._find, signatures_module._search
    for needle in NEEDLES + tuple(longest for _, _, longest in VERSIONS):
        size = 4 * window + 2 * len(needle)
        boundary = window * (1 + len(needle) // window)  # a window boundary with room for the whole needle before it
        positions = {0, size - len(needle)} | {boundary - 1 - k for k in range(len(needle))}
        for position in positions:
            data = bytearray(b"~" * size)
            data[position:position + len(needle)] = needle
            data = bytes(data)
            for low, high in ((0, None), (1, size), (window, size - 1), (position, position + len(needle)),
                              (position + 1, None), (0, position + len(needle) - 1)):
                assert find(data, needle, low, high) == data.find(needle, low, len(data) if high is None else high)
            for pattern, reach, _ in VERSIONS:
                assert _span(search(pattern, reach, data)) == _span(pattern.search(data)), (needle, position)


def test_windowed_searches_equal_single_searches_on_random_buffers(monkeypatch):
    rng = random.Random(1717)
    find, search = signatures_module._find, signatures_module._search
    longest = [item for _, _, item in VERSIONS]
    for iteration in range(2000):
        monkeypatch.setattr(signatures_module, "SCAN_WINDOW", rng.choice((1, 2, 3, 7, 16, 64, 1 << 20)))
        data = bytearray(rng.choice(b"ab0. /\x00~") for _ in range(rng.randint(0, 600)))
        for _ in range(rng.randint(0, 3)):
            piece = rng.choice(NEEDLES + tuple(longest))
            if rng.random() < 0.3:
                piece = piece[:rng.randint(0, len(piece))]  # a cut-off match must stay unmatched
            position = rng.randint(0, len(data))
            data[position:position] = piece
        data = bytes(data)
        needle = rng.choice(NEEDLES)
        low = rng.choice((0, 0, rng.randint(0, len(data) + 5)))
        high = rng.choice((None, len(data), rng.randint(0, len(data) + 5)))
        expected = data.find(needle, low, len(data) if high is None else high)
        assert find(data, needle, low, high) == expected, iteration
        for pattern, reach, _ in VERSIONS:
            assert _span(search(pattern, reach, data, low, high)) == _span(
                pattern.search(data, low, len(data) if high is None else high)), iteration


def _user_database():
    signatures = [{"name": f"User {index}", "content": needle.decode("latin-1")}
                  for index, needle in enumerate(USER_CONTENT)]
    return parse_user_database(json.dumps({"signatures": signatures}), "user.json")


@pytest.mark.parametrize(
    "needle, name",
    [(marker.needle, marker.name) for marker in CONTENT_MARKERS if not marker.headers_only]
    + [(needle, f"User {index}") for index, needle in enumerate(USER_CONTENT)],
    ids=repr,
)
def test_detections_do_not_depend_on_the_window(monkeypatch, needle, name):
    straddle = len(needle) // 2  # bytes of the needle before a window boundary
    padding = 128 - straddle  # sections start at a multiple of 0x200, so the needle straddles section offset 128
    data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3"),
                               SectionSpec(b".rdata", b"~" * padding + needle, SCN_DATA)]).build().bytes()
    info = parse_pe(data)
    database = _user_database()
    whole = detect_packer_compiler(info, data, user_signatures=database)  # one window covers the small file
    assert name in _names(whole)
    monkeypatch.setattr(signatures_module, "SCAN_WINDOW", 64)
    assert detect_packer_compiler(info, data, user_signatures=database) == whole


def test_the_searched_part_of_a_large_file_is_copied_once(monkeypatch):
    calls = []
    real = signatures_module._scan

    def counting(data):
        calls.append(len(data))
        return real(data)

    monkeypatch.setattr(signatures_module, "_scan", counting)
    monkeypatch.setattr(signatures_module, "MAX_MARKER_SCAN", 0x400)  # the file is "larger" than the scan limit
    data = PEBuilder(clr=True, sections=[SectionSpec(b".text", b"\xc3" * 0x800)]).build().bytes()
    assert len(data) > 0x400
    detections = detect_packer_compiler(parse_pe(data), data, user_signatures=_user_database())
    assert calls == [len(data)]
    assert detections


def test_content_searches_poll_between_windows(monkeypatch):
    monkeypatch.setattr(signatures_module, "SCAN_WINDOW", 256)
    data = b"\x00" * 1000 + b"needle"
    calls = []
    assert signatures_module._find(data, b"needle", poll=lambda: calls.append(1)) == 1000
    assert len(calls) == 3  # before the 2nd, 3rd and 4th window
    calls.clear()
    assert signatures_module._find(b"short", b"needle", poll=lambda: calls.append(1)) == -1 and calls == []
    calls.clear()
    pattern, reach, longest = VERSIONS[0]
    assert signatures_module._search(pattern, reach, data + longest, poll=lambda: calls.append(1)) is not None
    assert len(calls) == 3  # the match starts in the 4th window
