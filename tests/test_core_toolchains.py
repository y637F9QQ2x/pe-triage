"""Compilers found by their linker's headers or run-time strings, packer versions, and the spoofed .NET import."""

from __future__ import annotations

import os
import struct

import pytest

from pe_builder import SCN_CODE, SCN_DATA, SCN_RWX, PEBuilder, SectionSpec
from pe_triage.core import signatures
from pe_triage.core.anomalies import score_anomalies
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.render import render_text
from pe_triage.core.report import triage
from pe_triage.core.sigdata import DIGITAL_MARS, GHC, INTEL_CPP, NIM, TINY_C
from pe_triage.core.signatures import (
    detect_packer_compiler,
    mpress_version,
    pecompact_build,
    pecompact_version,
)

NOW = 1_800_000_000
TCC_X86 = bytes.fromhex("5589e581ec10000000908d45f050e80000000083c404b8000000008945fcb80000000050e80000000083c404")
TCC_X64 = bytes.fromhex("554889e54881ec30000000b8000000008945fcb8000000004989c24c89d1e8")
OPTLINK_STUB = b"Requires Win32   $" + bytes.fromhex("161f33d2b409cd21b8014ccd2100")


def _detect(data: bytes, with_content: bool = True):
    return detect_packer_compiler(parse_pe(data), data if with_content else None)


def _by_name(detections, name):
    for item in detections:
        if item.name == name:
            return item
    raise AssertionError(f"{name} not in {[item.name for item in detections]}")


def _names(detections):
    return {item.name for item in detections}


def _with_data(blob: bytes, **options) -> bytes:
    return PEBuilder(sections=[SectionSpec(b".text", b"\xc3" + b"\x90" * 15), SectionSpec(b".rdata", blob, SCN_DATA)],
                     **options).build().bytes()


# -- Tiny C --------------------------------------------------------------------------

def test_tiny_c_by_start_up_code_and_linker_headers():
    code = TCC_X86 + b"\xcc" * 8
    data = PEBuilder(linker=(6, 0), sections=[SectionSpec(b".text", code)],
                     imports=[("msvcrt.dll", ["__getmainargs"])]).build().bytes()
    assert data[:len(signatures._TCC_DOS_HEADER)] == signatures._TCC_DOS_HEADER
    tcc = _by_name(_detect(data), TINY_C)
    assert tcc.confidence == pytest.approx(0.84)
    assert tcc.evidence[1] == ("tcc's DOS header and stub, linker version 6.0 and no Rich header "
                               "(written by the tcc linker)")
    # without the file content only the entry point counts
    assert _by_name(_detect(data, with_content=False), TINY_C).confidence == pytest.approx(0.6)


def test_tiny_c_x64_and_legacy_prologue():
    x64 = PEBuilder(pe32_plus=True, sections=[SectionSpec(b".text", TCC_X64 + b"\xcc" * 8)]).build().bytes()
    assert _by_name(_detect(x64), TINY_C).evidence[0].startswith("entry point matches the Tiny C x64 start-up code")
    legacy = PEBuilder(sections=[SectionSpec(b".text", bytes.fromhex("5589e581ec0800000090e8") + b"\x00" * 8)]
                       ).build().bytes()
    assert _by_name(_detect(legacy), TINY_C).confidence == pytest.approx(0.4)


def test_tiny_c_linker_needs_every_trait():
    plain = PEBuilder(linker=(6, 0)).build()
    assert _by_name(_detect(plain.bytes()), TINY_C).confidence == pytest.approx(0.6)  # the linker headers alone
    assert TINY_C not in _names(_detect(PEBuilder(linker=(6, 0), rich=[(0x5D, 8168, 1)]).build().bytes()))
    assert TINY_C not in _names(_detect(PEBuilder(linker=(14, 29)).build().bytes()))
    assert TINY_C not in _names(_detect(PEBuilder(linker=(6, 0), clr=True).build().bytes()))
    changed = bytearray(plain.bytes())
    changed[0x45] ^= 0x01  # one byte of the stub differs
    assert TINY_C not in _names(_detect(bytes(changed)))


# -- Digital Mars ------------------------------------------------------------------

def _optlink(**options) -> bytes:
    return PEBuilder(dos_stub=OPTLINK_STUB, **options).build().bytes()


def test_digital_mars_by_optlink_stub_section_and_linker_version():
    data = _optlink(linker=(8, 0), sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b".CRT$XIA", b"\x00" * 8,
                                                                                          SCN_DATA)])
    assert parse_pe(data).e_lfanew == 0x60
    found = _by_name(_detect(data), DIGITAL_MARS)
    assert found.evidence == (
        "DOS stub 'Requires Win32' written by OPTLINK, the Digital Mars linker",
        "section named .CRT$XIA (Digital Mars C run-time initialisers)",
        "linker version 8.0 (Digital Mars 8.52-8.57)",
    )
    assert found.confidence == pytest.approx(0.69)
    assert _by_name(_detect(_optlink(linker=(7, 80))), DIGITAL_MARS).evidence[-1] == \
        "linker version 7.80 (Digital Mars 8.38-8.45)"
    assert DIGITAL_MARS not in _names(_detect(data, with_content=False))


def test_digital_mars_entry_point_and_version_without_the_stub():
    code = bytes.fromhex("558bec648b15000000006aff68") + b"\x00" * 16  # push ebp; mov ebp, esp; mov edx, fs:[0]
    data = PEBuilder(linker=(7, 80), sections=[SectionSpec(b".text", code)]).build().bytes()
    found = _by_name(_detect(data), DIGITAL_MARS)
    assert found.evidence[0].startswith("entry point matches the Digital Mars C/C++ entry point")
    assert found.evidence[1] == "linker version 7.80 (Digital Mars 8.38-8.45)"


def test_optlink_stub_of_a_d_program_counts_for_d():
    data = _optlink(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(
        b".data", b"This program will continue, but will not operate when using DMD ", SCN_DATA)])
    names = _names(_detect(data))
    assert DIGITAL_MARS not in names
    assert "DOS stub 'Requires Win32' (linked with OPTLINK)" in _by_name(_detect(data), "D (DMD/LDC)").evidence


def test_optlink_stub_needs_the_pe_header_at_0x60():
    data = PEBuilder(dos_stub=OPTLINK_STUB + b"\x00" * 8).build().bytes()  # PE header at 0x68
    assert DIGITAL_MARS not in _names(_detect(data))


# -- GHC, Intel C++, Nim ------------------------------------------------------------

def test_ghc_runtime_strings_and_version():
    blob = b' [("GHC RTS", "YES")\n\x00GHC version\x009.4.7\x00RTS way\x00'
    ghc = _by_name(_detect(_with_data(blob)), GHC)
    assert ghc.category == "compiler" and ghc.confidence == pytest.approx(0.95)
    assert ghc.evidence == ("GHC runtime information table (+RTS --info)",
                            "GHC version 9.4.7 (from the runtime information)")
    for message in (b"Use hs_init_with_rtsopts() to enable them.", b"Link with -rtsopts to enable them."):
        found = _by_name(_detect(_with_data(b"Most RTS options are disabled. " + message)), GHC)
        assert found.confidence == pytest.approx(0.9)
    # a version string that does not end where expected is not trusted
    loose = _by_name(_detect(_with_data(b' [("GHC RTS", "YES")\n\x00GHC version\x009.4.7-x\x00')), GHC)
    assert len(loose.evidence) == 1
    # "GHC version" without other GHC evidence does not detect GHC
    assert GHC not in _names(_detect(_with_data(b"GHC version\x009.4.7\x00")))


def test_intel_compiler_banner_and_dispatch_message():
    banner = b"-defaultlib:libmmt Intel(R) C++ Compiler for 32-bit applications, Version 11.1 Build 20100414 \x00"
    intel = _by_name(_detect(_with_data(banner)), INTEL_CPP)
    assert intel.evidence == ("Intel C++ compiler banner (for 32-bit applications, version 11.1)",)
    x64 = b"Intel(R) C++ Compiler for applications running on Intel(R) 64, Version 19.1.3.311 Build 2020\x00"
    assert "version 19.1.3.311" in _by_name(_detect(_with_data(x64)), INTEL_CPP).evidence[0]
    bare = _by_name(_detect(_with_data(b"Intel(R) C++ Compiler for \x00")), INTEL_CPP)
    assert bare.evidence == ("Intel C++ compiler banner",)
    message = (b"Please verify that both the operating system and the processor support Intel(R) X87, CMOV, MMX, "
               b"SSE and SSE2 instructions.")
    assert _by_name(_detect(_with_data(message)), INTEL_CPP).confidence == pytest.approx(0.7)


@pytest.mark.parametrize("blob, confidence", [
    (b"lib/system/fatal.nim", 0.8),
    (b"C:\\nim\\lib\\system\\io.nim\x00", 0.7),
    (b"NimMainModule\x00", 0.6),
    (b"@m..@s..@slib@ssystem.nim.c\x00", 0.7),
    (b"SIGSEGV: Illegal storage access. (Attempt to read from nil?)\n", 0.85),
])
def test_nim_markers(blob, confidence):
    assert _by_name(_detect(_with_data(blob)), NIM).confidence == pytest.approx(confidence)


def test_nim_file_name_markers_need_the_exact_name():
    assert NIM not in _names(_detect(_with_data(b"radio.nimbus\x00animMain\x00")))


# -- packer versions ------------------------------------------------------------------

def _mpress(text: bytes, version: bytes = b"v2.19") -> bytes:
    data = bytearray(PEBuilder(sections=[SectionSpec(b".MPRESS1", b"\xc3"), SectionSpec(b".MPRESS2", b"x", SCN_DATA)]
                               ).build().bytes())
    data[0x2E:0x2E + len(text)] = text
    data[0x1F2:0x1F2 + len(version)] = version
    return bytes(data)


def test_mpress_version_from_the_dos_header():
    data = _mpress(b"Win32 .EXE.\r\n")
    assert mpress_version(data) == "2.19"
    mpress = _by_name(_detect(data), "MPRESS")
    assert "MPRESS text in the DOS header with the version string v2.19" in mpress.evidence
    assert mpress.confidence == pytest.approx(0.99)  # two section names (0.85 each) and the DOS header text
    assert mpress_version(_mpress(b"It's .NET EXE", b"\x00" * 5)) == ""
    assert "MPRESS text in the DOS header" in _by_name(_detect(_mpress(b"Win64 .DLL.\r\n", b"xxxxx")), "MPRESS").evidence
    assert mpress_version(PEBuilder().build().bytes()) is None
    assert mpress_version(b"MZ") is None


def _pecompact(build) -> bytes:
    built = PEBuilder(sections=[SectionSpec(b"pec1", b"\xc3"), SectionSpec(b".rsrc", b"x", SCN_DATA)]).build()
    if build is not None:
        header = built.section_header(0)
        built.data[header + 24:header + 28] = b"PEC2"
        built.u32(header + 28, build)
    return built.bytes()


@pytest.mark.parametrize("build, version", [
    (20240, "2.78a"), (20348, "3.03.23b"), (0, "2.20-2.68"), (20400, "3.x (build 20400)"), (20100, "2.x (build 20100)"),
])
def test_pecompact_build_from_the_first_section_header(build, version):
    data = _pecompact(build)
    assert pecompact_build(parse_pe(data), data) == build
    assert pecompact_version(build) == version
    found = _by_name(_detect(data), "PECompact")
    assert f"first section header holds PECompact's PEC2 marker with build {build} (version {version})" in found.evidence


def test_pecompact_build_needs_the_marker():
    data = _pecompact(None)
    assert pecompact_build(parse_pe(data), data) is None
    assert "PEC2 marker" not in " ".join(_by_name(_detect(data), "PECompact").evidence)
    info = parse_pe(data)
    assert pecompact_build(info, data[:info.e_lfanew + 24 + 0xE0 + 20]) is None  # truncated section table


def test_aspack_and_themida_versions_from_their_stubs():
    aspack = PEBuilder(sections=[SectionSpec(b".text", bytes.fromhex("60e803000000e9eb045d4555c3e801") + b"\x00" * 16)]
                       ).build().bytes()
    found = _by_name(_detect(aspack), "ASPack")
    assert found.evidence[0].endswith("(stub of version 2.12-2.42)")
    themida = PEBuilder(sections=[SectionSpec(b".text", bytes.fromhex("83ec045053e801000000cc588bd840") + b"\x00" * 16,
                                              SCN_RWX)]).build().bytes()
    assert _by_name(_detect(themida), "Themida/WinLicense").evidence[0].endswith("(stub of version 2.0.1.0-2.1.8.0)")


def test_aspack_and_themida_versions_from_section_names():
    sections = [SectionSpec(b".text", b"\xc3"), SectionSpec(b".aspack", b"x", SCN_RWX), SectionSpec(b".adata", b"y", SCN_DATA)]
    aspack = _by_name(_detect(PEBuilder(sections=sections).build().bytes()), "ASPack")
    assert aspack.evidence[-1] == "sections named .aspack and .adata (written by ASPack 2.12 or later)"
    assert aspack.confidence == pytest.approx(0.84)
    stub = bytes.fromhex("60e870050000eb4c") + b"\x00" * 16
    versioned = PEBuilder(sections=[SectionSpec(b".text", stub)] + sections[1:]).build().bytes()
    assert not any("2.12 or later" in text for text in _by_name(_detect(versioned), "ASPack").evidence)
    old = bytes.fromhex("b800000000600bc07458e8000000005805530000008038e975") + b"\x00" * 16
    themida = PEBuilder(sections=[SectionSpec(b".text", old, SCN_CODE), SectionSpec(b".themida", b"x", SCN_RWX)]
                        ).build().bytes()
    evidence = _by_name(_detect(themida), "Themida/WinLicense").evidence
    assert evidence[0].endswith("(stub of version 1.0.x-1.8.0)") and not any("3.x" in text for text in evidence)


# -- mscoree.dll import without a CLR header ------------------------------------------------

def _spoofed(directory: bool = True) -> bytes:
    options = dict(sections=[SectionSpec(b".text", os.urandom(0x400))],
                   imports=[("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress"]), ("mscoree.dll", ["_CorExeMain"])])
    if directory:
        options["directories"] = {14: (0x1000, 0x48)}
    return PEBuilder(**options).build().bytes()


def test_mscoree_import_without_a_valid_clr_header_is_an_anomaly_not_dotnet():
    report = triage(_spoofed(), "spoof.exe", now=NOW)
    assert ".NET assembly" not in _names(report.detections)
    by_name = {item.name: item for item in report.anomalies}
    assert by_name["clr_header_invalid"].severity == "high"
    assert by_name["mscoree_import_without_clr"].severity == "medium"
    assert by_name["mscoree_import_without_clr"].detail.startswith(
        "imports mscoree.dll!_CorExeMain but the CLR header is not valid")
    text = render_text(report)
    assert "Format: PE32 executable for x86, Windows console\n" in text and ".NET assembly" not in text


def test_mscoree_import_without_the_com_descriptor():
    data = _spoofed(directory=False)
    anomalies = score_anomalies(parse_pe(data), data, NOW)
    detail = next(item.detail for item in anomalies if item.name == "mscoree_import_without_clr")
    assert "the COM descriptor directory is not set" in detail


def test_real_assemblies_have_no_mscoree_anomaly():
    data = PEBuilder(clr=True, imports=[("mscoree.dll", ["_CorDllMain"])], dll=True).build().bytes()
    report = triage(data, now=NOW)
    assert ".NET assembly" in _names(report.detections)
    assert "mscoree_import_without_clr" not in {item.name for item in report.anomalies}
    other = PEBuilder(imports=[("mscoree.dll", ["CorBindToRuntimeEx"])]).build().bytes()
    assert "mscoree_import_without_clr" not in {item.name for item in score_anomalies(parse_pe(other), other, NOW)}


def test_struct_layout_of_the_tcc_header_constant():
    header = signatures._TCC_DOS_HEADER
    assert len(header) == 0x84 and struct.unpack_from("<I", header, 0x3C)[0] == 0x80 and header[0x80:] == b"PE\x00\x00"
