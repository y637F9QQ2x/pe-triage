from __future__ import annotations

import pytest

from pe_builder import SCN_DATA, SCN_RWX, PEBuilder, SectionSpec
from pe_triage.core.errors import ParseError
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.signatures import (
    CATEGORIES,
    CATEGORY_COMPILER,
    CATEGORY_PACKER,
    CATEGORY_PROTECTOR,
    CONTENT_MARKERS,
    DELPHI,
    ENTRY_SIGNATURES,
    GCC_NAME,
    SECTION_SIGNATURES,
    BytePattern,
    Detection,
    detect_packer_compiler,
    visual_studio_for_linker,
)


def _fill(pattern: BytePattern, filler: int = 0x41) -> bytes:
    return bytes(filler if value is None else value for value in pattern.values)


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
    pattern = BytePattern.parse("60 BE ?? ?? ?? ?? 8D be")
    assert pattern.values == (0x60, 0xBE, None, None, None, None, 0x8D, 0xBE)
    assert pattern.matches(b"\x60\xbe\x01\x02\x03\x04\x8d\xbe")
    assert pattern.matches(b"xx\x60\xbe\x01\x02\x03\x04\x8d\xbe", 2)
    assert not pattern.matches(b"\x60\xbe\x01\x02\x03\x04\x8d")
    assert not pattern.matches(b"\x61\xbe\x01\x02\x03\x04\x8d\xbe")
    assert not pattern.matches(b"\x60\xbe\x01\x02\x03\x04\x8d\xbe", -1)
    for text in ("", "6", "GG", "60 ?", "600"):
        with pytest.raises(ParseError):
            BytePattern.parse(text)


@pytest.mark.parametrize("signature", ENTRY_SIGNATURES, ids=lambda item: item.description)
def test_every_entry_signature(signature):
    code = _fill(signature.pattern) + b"\xc3" * 16
    built = PEBuilder(pe32_plus=signature.machine == "x64", sections=[SectionSpec(b".text", code)]).build()
    detections = _detect(built.bytes(), with_content=False)
    found = _by_name(detections, signature.name)
    assert found.category == signature.category
    assert found.confidence == pytest.approx(signature.confidence)
    assert any("entry point matches" in text for text in found.evidence)


def test_spec_upx_pattern():
    code = bytes.fromhex("60BE00104000 8DBE00F0FFFF".replace(" ", "")) + b"\x57\x83\xcd\xff"
    detections = _detect(PEBuilder(sections=[SectionSpec(b"UPX0", b"", SCN_RWX, virtual_size=0x4000, raw_size=0),
                                             SectionSpec(b"UPX1", code + b"\x00" * 100, SCN_RWX)],
                                   entry=(1, 0)).build().bytes())
    upx = _by_name(detections, "UPX")
    assert upx.category == CATEGORY_PACKER
    # entry stub (0.9) and two section names (0.8 each): 1 - 0.1 * 0.2 * 0.2, capped at 0.99
    assert upx.confidence == pytest.approx(0.99)
    assert len(upx.evidence) == 3
    assert "section named UPX0" in upx.evidence and "section named UPX1" in upx.evidence


@pytest.mark.parametrize(
    "signature, alias",
    [(signature, alias) for signature in SECTION_SIGNATURES for alias in signature.section_names],
    ids=lambda value: value if isinstance(value, str) else value.name,
)
def test_every_section_signature(signature, alias):
    data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(alias.encode(), b"x", SCN_DATA)]).build().bytes()
    found = _by_name(_detect(data, with_content=False), signature.name)
    assert found.category == signature.category
    assert found.evidence[0] == f"section named {alias}"
    if alias in (".themida", ".winlice"):  # without an older entry stub these names mean Themida/WinLicense 3.x
        assert found.evidence[1:] == (f"section named {alias} without an older entry stub (Themida/WinLicense 3.x)",)
    else:
        assert found.evidence == (f"section named {alias}",)


def test_section_names_match_case_insensitively():
    data = PEBuilder(sections=[SectionSpec(b".VMP0", b"\xc3")]).build().bytes()
    assert "VMProtect" in _names(_detect(data))


def test_blank_section_names_suggest_themida():
    blank = PEBuilder(sections=[SectionSpec(b"        ", b"\xc3"), SectionSpec(b"", b"x", SCN_DATA),
                                SectionSpec(b".rsrc", b"r", SCN_DATA)]).build().bytes()
    themida = _by_name(_detect(blank), "Themida/WinLicense")
    assert themida.confidence == pytest.approx(0.4)
    assert themida.category == CATEGORY_PROTECTOR
    unprintable = PEBuilder(sections=[SectionSpec(b"\x01\x02abc", b"\xc3"), SectionSpec(b"\xffx", b"x", SCN_DATA)]).build()
    assert "Themida/WinLicense" in _names(_detect(unprintable.bytes()))
    single = PEBuilder(sections=[SectionSpec(b"", b"\xc3"), SectionSpec(b".data", b"x", SCN_DATA)]).build().bytes()
    assert "Themida/WinLicense" not in _names(_detect(single))
    spaced = PEBuilder(sections=[SectionSpec(b"a b", b"\xc3"), SectionSpec(b"c d", b"x", SCN_DATA)]).build().bytes()
    assert "Themida/WinLicense" not in _names(_detect(spaced))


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
        linker=(2, 25), timestamp=0x2A425E19,
        sections=[SectionSpec(b"CODE", b"\xc3"), SectionSpec(b"DATA", b"SysInit\x00", SCN_DATA),
                  SectionSpec(b".itext", b"\xc3")],
        imports=[("rtl120.bpl", ["@Sysinit@@InitExe$qqrpv"]), ("borlndmm.dll", ["GetMemory"])],
    ).build().bytes()
    delphi = _by_name(_detect(data), DELPHI)
    assert delphi.category == CATEGORY_COMPILER
    assert delphi.confidence == pytest.approx(0.99)
    joined = " | ".join(delphi.evidence)
    for text in (".itext", "CODE and DATA", "Borland package rtl120.bpl", "borlndmm.dll", "SysInit symbols",
                 "unit name SysInit", "linker version 2.25", "0x2A425E19"):
        assert text in joined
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


def test_foreign_content_and_other_borland_linker_versions():
    data = PEBuilder(sections=[SectionSpec(b".itext", b"\xc3")], linker=(2, 30)).build().bytes()
    delphi = _by_name(_detect(data), DELPHI)
    assert all("linker version" not in text for text in delphi.evidence)
    assert GCC_NAME not in _names(_detect(data))
    # content that is not an MZ image (not the buffer the headers came from) is tolerated
    info = parse_pe(data)
    assert detect_packer_compiler(info, b"XX" + data[2:]) == detect_packer_compiler(info, data)
