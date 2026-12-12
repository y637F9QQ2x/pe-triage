"""Compilers found by their run-time strings or section names, and the spoofed .NET import."""

from __future__ import annotations

import pytest

from noise import noise
from pe_builder import SCN_DATA, PEBuilder, SectionSpec
from pe_triage.core import sigdata
from pe_triage.core.anomalies import score_anomalies
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.render import render_text
from pe_triage.core.report import triage
from pe_triage.core.sigdata import D_NAME, GHC, NIM
from pe_triage.core.signatures import detect_packer_compiler

NOW = 1_800_000_000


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


# -- D --------------------------------------------------------------------------------

def test_d_by_its_runtime_sections():
    data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b".minfo", b"\x00" * 8, SCN_DATA),
                               SectionSpec(b"._deh", b"\x00" * 8, SCN_DATA)]).build().bytes()
    found = _by_name(_detect(data), D_NAME)
    assert found.evidence == ("section named .minfo", "section named ._deh")
    assert found.confidence == pytest.approx(0.84)


def test_toolchains_without_a_public_identifier_are_not_built_in():
    # Tiny C, Digital Mars, Intel C++, Free Pascal and Borland C++ were recognised by start-up code, DOS stubs or
    # banners whose only sources were third-party signature collections; they are not built in any more
    for removed in ("TINY_C", "DIGITAL_MARS", "INTEL_CPP", "BORLAND_CPP"):
        assert not hasattr(sigdata, removed)
    banner = b"Intel(R) C++ Compiler for 32-bit applications, Version 11.1 Build 20100414 \x00"
    assert _detect(_with_data(banner)) == []


# -- GHC, Nim ---------------------------------------------------------------------------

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


# -- mscoree.dll import without a CLR header ------------------------------------------------

def _spoofed(directory: bool = True) -> bytes:
    options = dict(sections=[SectionSpec(b".text", noise(251, 0x400))],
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
