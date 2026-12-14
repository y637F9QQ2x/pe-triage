"""Detections from jump chains (user signatures), .NET metadata, resources, overlays, versions and UPX names."""

from __future__ import annotations

import struct

import pytest

from pe_builder import SCN_CODE, SCN_DATA, SCN_RWX, PEBuilder, SectionSpec, version_info_blob
from pe_triage.core.overlay import PYINSTALLER_MAGIC
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.signatures import detect_packer_compiler, go_version
from pe_triage.core.userdb import parse_user_database

#: Synthetic stub code (mov eax, 'MYPK'; push eax; ret; then the marker bytes 57 4D 59 4B and NOPs).
STUB = bytes.fromhex("b84d59504b50c3") + bytes.fromhex("574d594b") + b"\x90" * 16
STUB_SIGNATURE = "B8 4D 59 ?? ?? 50 C3"


def _detect(data: bytes, **options):
    return detect_packer_compiler(parse_pe(data), data, **options)


def _by_name(detections, name):
    for item in detections:
        if item.name == name:
            return item
    raise AssertionError(f"{name} not in {[item.name for item in detections]}")


def _names(detections):
    return {item.name for item in detections}


def _rel32(source: int, target: int) -> bytes:
    return struct.pack("<i", target - (source + 5))


# -- entry point --------------------------------------------------------------------

def test_user_signatures_also_match_behind_a_jump():
    database = parse_user_database(f"[My stub]\nsignature = {STUB_SIGNATURE}\nep_only = true\n", "mine.txt")
    data = PEBuilder(sections=[SectionSpec(b".text", b"\xe9" + _rel32(0x1000, 0x2000) + b"\xcc" * 8),
                               SectionSpec(b".x", STUB, SCN_RWX)]).build().bytes()
    stub = _by_name(_detect(data, user_signatures=database), "My stub")
    assert stub.evidence == ("entry point matches a user signature from mine.txt",)
    # without the file content only the bytes at the entry point are compared
    assert "My stub" not in _names(detect_packer_compiler(parse_pe(data), user_signatures=database))


def test_stub_code_alone_is_no_detection():
    # no packer, protector or compiler start-up byte signatures are built in
    for code in (STUB, b"\x68" + struct.pack("<I", 0x401010) + b"\xe8\x00\x00\x00\x00" + b"\x00" * 6 + b"VB5!"):
        data = PEBuilder(sections=[SectionSpec(b".text", code + b"\x90" * 32)]).build().bytes()
        assert _detect(data) == []


# -- Rich header ---------------------------------------------------------------------

def test_rich_header_is_evidence_for_microsofts_linker_only():
    data = PEBuilder(rich=[(0x102, 30133, 1), (0x105, 30133, 9)]).build().bytes()
    msvc = _by_name(_detect(data), "Microsoft Visual C++")
    assert msvc.evidence == ("Rich header present (written by Microsoft link.exe)",
                             "linker version 14.29 (Visual Studio 2019)")
    # the product ids are not named (Microsoft publishes no table of them)
    assert not any("Linker1400" in text or "build 30133" in text for text in msvc.evidence)


# -- .NET -------------------------------------------------------------------------------

@pytest.mark.parametrize(
    "strings, user_strings, name",
    [(["ConfusedByAttribute"], [], "ConfuserEx"),
     ([], ["costura.costura.dll.compressed"], "Costura.Fody"),
     (["Costura", "AssemblyLoader"], [], "Costura.Fody")],
)
def test_dotnet_protectors(strings, user_strings, name):
    data = PEBuilder(clr=True, clr_strings=strings, clr_user_strings=user_strings).build().bytes()
    found = _by_name(_detect(data), name)
    assert found.category in ("protector", "bundler")
    assert ".NET assembly" in _names(_detect(data))


def test_proprietary_dotnet_protector_names_are_not_built_in():
    strings = ["SmartAssembly.Attributes", "PoweredByAttribute", "DotfuscatorAttribute", "BabelObfuscatorAttribute",
               "<AgileDotNetRT>", "ZYXDNGuarder"]
    data = PEBuilder(clr=True, clr_strings=strings, clr_user_strings=['Eziriz\'s ".NET Reactor"']).build().bytes()
    assert _names(_detect(data)) == {".NET assembly"}


def test_dotnet_protector_names_without_a_valid_clr_header_do_not_count():
    data = PEBuilder(clr=True, clr_cb=0x10, clr_strings=["ConfusedByAttribute"]).build().bytes()
    names = _names(_detect(data))
    assert "ConfuserEx" not in names and ".NET assembly" not in names


def test_confuserex_version_string():
    data = PEBuilder(clr=True, sections=[SectionSpec(b".text", b"\x00" * 16 + b"ConfuserEx v1.6.0" + b"\x00" * 16)])
    names = _detect(data.build().bytes())
    assert "ConfuserEx version string v1.6.0" in _by_name(names, "ConfuserEx").evidence
    bare = PEBuilder(clr=True, sections=[SectionSpec(b".text", b"\x00" * 16 + b"ConfuserEx v.x" + b"\x00" * 16)])
    assert _by_name(_detect(bare.build().bytes()), "ConfuserEx").evidence == ("ConfuserEx version string",)


def test_mixed_mode_assemblies():
    data = PEBuilder(clr=True, clr_flags=0x10).build().bytes()
    mixed = _by_name(_detect(data), ".NET mixed-mode assembly")
    assert "NATIVE_ENTRYPOINT set" in mixed.evidence[0]
    assert ".NET mixed-mode assembly" not in _names(_detect(PEBuilder(clr=True).build().bytes()))


# -- resources ------------------------------------------------------------------------

def test_resource_detections():
    data = PEBuilder(resources=[("PYTHONSCRIPT", 1, 0, b"\x12\x34\x56\x78rest"), (10, ">AUTOHOTKEY SCRIPT<", 1033, b"x"),
                                (10, "CABINET", 1033, b"MSCF")]).build().bytes()
    found = _detect(data)
    assert len(_by_name(found, "py2exe").evidence) == 2
    assert "AutoHotkey" in _names(found)
    assert "IExpress" not in _names(found)  # not built in: no public primary source for the resource name


@pytest.mark.parametrize(
    "key, value, name",
    [("SquirrelAwareVersion", "1", "Squirrel installer"), ("squirrelawareversion", "1", "Squirrel installer")],
)
def test_version_information_detections(key, value, name):
    data = PEBuilder(resources=[(16, 1, 1033, version_info_blob([(key, value)]))]).build().bytes()
    found = _by_name(_detect(data), name)
    assert found.evidence[0].startswith(f"version information {key} = ")


def test_installer_product_names_in_the_version_information_are_not_built_in():
    strings = [("Comments", "This installation was built with Inno Setup."),
               ("FileDescription", "InstallShield (R) Setup Launcher"), ("ProductName", "Setup Factory 9 Runtime"),
               ("InternalName", "Wextract")]
    data = PEBuilder(resources=[(16, 1, 1033, version_info_blob(strings))]).build().bytes()
    assert _detect(data) == []


# -- overlay ----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "overlay, name",
    [(b"\x00\x00\x00\x00\xef\xbe\xad\xdeNullsoftInst", "NSIS"), (b"7z\xbc\xaf\x27\x1c" + b"\x00" * 16, "7-Zip SFX"),
     (b"Rar!\x1a\x07\x00" + b"\x00" * 8, "WinRAR SFX"), (b"PK\x03\x04" + b"\x00" * 16, "ZIP self-extractor"),
     (b"MSCF\x00\x00\x00\x00" + b"\x00" * 8, "CAB self-extractor")],
)
def test_overlay_detections(overlay, name):
    assert name in _names(_detect(PEBuilder(overlay=overlay).build().bytes()))


def test_overlay_versions_and_wix():
    data = PEBuilder(overlay=b"Inno Setup Setup Data (6.2.2)" + b"\x00" * 32).build().bytes()
    inno = _by_name(_detect(data), "Inno Setup")
    assert any("(version 6.2.2)" in text for text in inno.evidence)
    pyinstaller = _by_name(_detect(PEBuilder(overlay=b"\x01" * 64 + PYINSTALLER_MAGIC + b"\x01" * 80).build().bytes()),
                           "PyInstaller")
    assert "the overlay is PyInstaller archive" in pyinstaller.evidence
    assert not any("Python " in text for text in pyinstaller.evidence)  # the cookie is not decoded
    wix = PEBuilder(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b".wixburn", b"\x00" * 56, SCN_DATA)],
                    overlay=b"MSCF\x00\x00\x00\x00" + b"\x00" * 8).build().bytes()
    found = _detect(wix)
    assert "WiX Burn bootstrapper" in _names(found) and "CAB self-extractor" not in _names(found)


def test_pyinstaller_cookie_behind_an_overlay_of_another_type():
    # the overlay starts like gzip data (no detection of its own), the cookie magic is at the end of the file
    data = PEBuilder(overlay=b"\x1f\x8b\x08" + b"\x02" * 300 + PYINSTALLER_MAGIC + b"\x02" * 80).build().bytes()
    found = _by_name(_detect(data), "PyInstaller")
    assert found.evidence == ("PyInstaller archive cookie", "PyInstaller archive cookie at the end of the file")


# -- versions and content -----------------------------------------------------------------

def _go_inline(version: bytes) -> bytes:
    return b"\xff Go buildinf:" + bytes([8, 2]) + b"\x00" * 16 + bytes([len(version)]) + version + b"\x00" * 8


def test_go_versions():
    data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3" * 16 + _go_inline(b"go1.21.5"))]).build().bytes()
    assert go_version(parse_pe(data), data) == "go1.21.5"
    assert "Go version go1.21.5 (from the build information)" in _by_name(_detect(data), "Go").evidence
    # Go before 1.18: pointers to a string header {data, len}
    base = 0x400000
    blob = bytearray(b"\xff Go buildinf:" + bytes([4, 0]) + struct.pack("<II", base + 0x1040, 0) + b"\x00" * 8)
    blob += b"\x00" * (0x40 - len(blob)) + struct.pack("<II", base + 0x1050, 8) + b"\x00" * 8 + b"go1.16.3"
    data = PEBuilder(sections=[SectionSpec(b".text", bytes(blob))]).build().bytes()
    assert go_version(parse_pe(data), data) == "go1.16.3"
    for broken in (_go_inline(b"x1.21"), _go_inline(b"\xffbad"), b"\xff Go buildinf:" + bytes([3, 0]) + b"\x00" * 32,
                   b"\xff Go buildinf:" + bytes([4, 0]) + struct.pack("<II", 0x7FFF0000, 0) + b"\x00" * 12,
                   b"\xff Go buildinf:" + bytes([8, 2]) + b"\x00" * 16 + b"\x80\x80\x80\x80\x80\x80",
                   b"\xff Go buildinf:"):
        data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3" * 16 + broken + b"\x00" * 4)]).build().bytes()
        assert go_version(parse_pe(data), data) == ""
    pointer_to_nowhere = bytearray(blob)
    struct.pack_into("<II", pointer_to_nowhere, 0x40, 0x7FFF0000, 8)
    data = PEBuilder(sections=[SectionSpec(b".text", bytes(pointer_to_nowhere))]).build().bytes()
    assert go_version(parse_pe(data), data) == ""


def test_rust_commit_hashes_and_std_imports():
    path = b"/rustc/" + b"90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf" + b"/library/std/src/rt.rs"
    data = PEBuilder(sections=[SectionSpec(b".text", b"\xc3" + path)]).build().bytes()
    assert ("rustc source path in the file (rustc commit 90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf)"
            in _by_name(_detect(data), "Rust").evidence)
    data = PEBuilder(imports=[("std-0123456789abcdef.dll", ["x"])]).build().bytes()
    assert "Rust" in _names(_detect(data))


def test_version_strings_and_groups():
    text = (b"FPC 3.2.2 [2021/05/16] for x86_64 - Win64\x00Chrome/120.0.6099.291 Electron/28.3.3\x00"
            b"Unable to change DLL search path!\x00Out of memory creating sys.path!\x00"
            b"Unable to calculate directory of executable!\x00")
    found = _detect(PEBuilder(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b".rdata", text, SCN_DATA)])
                    .build().bytes())
    assert "build string Electron 28.3.3 (Chrome 120.0.6099.291)" in _by_name(found, "Electron").evidence
    # strings without a public primary source are not built in (Free Pascal's banner, cx_Freeze's messages)
    assert "Free Pascal" not in _names(found) and "cx_Freeze" not in _names(found)


def test_dotnet_single_file_bundles():
    signature = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
    bundle = PEBuilder(sections=[SectionSpec(b".data", struct.pack("<Q", 0x123456) + signature, SCN_DATA)]).build()
    assert ".NET single-file bundle" in _names(_detect(bundle.bytes()))
    host = PEBuilder(sections=[SectionSpec(b".data", struct.pack("<Q", 0) + signature, SCN_DATA)]).build()
    assert ".NET application host" in _names(_detect(host.bytes()))


# -- UPX -----------------------------------------------------------------------------------

def test_upx_magic_and_section_names():
    built = PEBuilder(sections=[SectionSpec(b"UPX0", b"", SCN_RWX, virtual_size=0x4000, raw_size=0),
                                SectionSpec(b"UPX1", STUB, SCN_RWX)], entry=(1, 0)).build()
    data = bytearray(built.data)
    data[0x1C0:0x1C4] = b"UPX!"  # in the headers, after the section table
    found = _detect(bytes(data))
    upx = _by_name(found, "UPX")
    assert upx.evidence == ("section named UPX0", "section named UPX1", "UPX! magic in the PE headers")
    # the pack header is not decoded here (that is left to UPX Unpacker), so there is no "UPX (modified)"
    assert "UPX (modified)" not in _names(found)


# -- user signatures --------------------------------------------------------------------------

def test_user_signatures():
    database = parse_user_database(
        f"[My EP stub]\nsignature = {STUB_SIGNATURE}\nep_only = true\n"
        "[Somewhere in the code]\nsignature = 57 4D 59 4B\nep_only = false\n"
        "[Not present]\nsignature = 11 22 33 44\nep_only = false\n", "mine.txt")
    data = PEBuilder(sections=[SectionSpec(b".text", STUB)]).build().bytes()
    found = _detect(data, user_signatures=database)
    assert _by_name(found, "My EP stub").evidence == ("entry point matches a user signature from mine.txt",)
    assert _by_name(found, "Somewhere in the code").evidence == (
        "section .text contains a user signature from mine.txt",)
    assert _by_name(found, "My EP stub").category == "user"
    assert "Not present" not in _names(found)
    json_db = parse_user_database('{"signatures": [{"name": "Sec", "section": ".text"}, '
                                  '{"name": "Txt", "content": "4D 59", "category": "tool"}, '
                                  '{"name": "Code", "content": "WMYK"}]}')
    found = _detect(data, user_signatures=json_db)
    assert _by_name(found, "Sec").evidence == ("section named .text matches a user signature from the user signature file",)
    assert "Txt" not in _names(found)  # content is a literal string, not a pattern
    assert _by_name(found, "Code").evidence == ("file contains a user signature from the user signature file",)
    headers_only = detect_packer_compiler(parse_pe(data), None, user_signatures=database)
    assert "My EP stub" in _names(headers_only) and "Somewhere in the code" not in _names(headers_only)


def test_proprietary_run_time_strings_are_not_built_in():
    text = (b"\xeb\x10fb:C++HOOK\x90\xe9\x00\x00\x00\x00Borland C++ - Copyright\x00AU3!EA06\x00"
            b"Intel(R) C++ Compiler for 32-bit applications, Version 11.1\x00Wise Installation Wizard\x00"
            b"WATCOM C/C++32 Run-Time system\x00")
    data = PEBuilder(linker=(2, 25), sections=[SectionSpec(b".text", b"\xc3", SCN_CODE),
                                               SectionSpec(b".rdata", text, SCN_DATA)]).build().bytes()
    names = _names(_detect(data))
    assert names == {"GCC (MinGW/Cygwin)"}  # only the linker version 2.25 (GNU ld) remains
