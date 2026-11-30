"""Detections added for jump chains, .NET protectors, resources, overlays, versions, UPX and user signatures."""

from __future__ import annotations

import struct

import pytest

from pe_builder import SCN_CODE, SCN_DATA, SCN_RWX, PEBuilder, SectionSpec, version_info_blob
from pe_triage.core.overlay import PYINSTALLER_MAGIC
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.signatures import detect_packer_compiler, go_version, upx_info
from pe_triage.core.userdb import parse_user_database

UPX_STUB = bytes.fromhex("60be00104000 8dbe00f0ffff".replace(" ", "")) + b"\x57\x83\xcd\xff" + b"\x90" * 16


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


# -- entry point ------------------------------------------------------------------

def test_stubs_behind_a_jump_are_found():
    data = PEBuilder(sections=[SectionSpec(b".text", b"\xe9" + _rel32(0x1000, 0x2000) + b"\xcc" * 8),
                               SectionSpec(b".x", UPX_STUB, SCN_RWX)]).build().bytes()
    upx = _by_name(_detect(data), "UPX")
    assert upx.evidence == ("code reached from the entry point through jmp rel32 matches the UPX x86 stub "
                            "(pushad; mov esi, imm32; lea edi, [esi+disp32])",)
    # without the file content only the bytes at the entry point are compared
    assert "UPX" not in _names(detect_packer_compiler(parse_pe(data)))


def test_the_first_place_with_a_known_stub_wins():
    stub = bytes.fromhex("eb06 68 00104000 c3 9c60 e802000000 33c08bc483c004938be38b5bfc81eb".replace(" ", ""))
    data = PEBuilder(sections=[SectionSpec(b".text", stub + b"\x90" * 32)]).build().bytes()
    names = _names(_detect(data))
    assert "PECompact" in names and "PEBundle" not in names  # PEBundle's stub follows PECompact 1.x's jump


def test_nop_padding_before_a_stub():
    data = PEBuilder(sections=[SectionSpec(b".text", b"\x90\x90" + UPX_STUB)]).build().bytes()
    assert _by_name(_detect(data), "UPX").evidence[0].endswith("after 2 NOP byte(s)")


def test_signatures_apply_to_their_machine_only():
    x64_stub = bytes.fromhex("48 83 EC 28 E8 00 00 00 00 48 83 C4 28 E9 00 00 00 00".replace(" ", ""))
    x86 = PEBuilder(sections=[SectionSpec(b".text", x64_stub)]).build().bytes()
    x64 = PEBuilder(pe32_plus=True, sections=[SectionSpec(b".text", x64_stub)]).build().bytes()
    assert "Microsoft Visual C++" not in _names(_detect(x86))
    assert "x64 mainCRTStartup" in _by_name(_detect(x64), "Microsoft Visual C++").evidence[0]


def test_visual_basic_project_header():
    code = b"\x68" + struct.pack("<I", 0x401010) + b"\xe8\x00\x00\x00\x00" + b"\x00" * 6 + b"VB5!" + b"\x00" * 16
    data = PEBuilder(sections=[SectionSpec(b".text", code)], imports=[("MSVBVM60.DLL", ["ThunRTMain"])]).build().bytes()
    vb = _by_name(_detect(data), "Visual Basic 6")
    assert "entry point pushes the VB5! project header and calls ThunRTMain" in vb.evidence
    vb5 = PEBuilder(sections=[SectionSpec(b".text", code)], imports=[("msvbvm50.dll", ["ThunRTMain"])]).build().bytes()
    assert "Visual Basic 5" in _names(_detect(vb5))
    other = code.replace(b"VB5!", b"XXXX")
    assert "Visual Basic 6" not in _names(_detect(PEBuilder(sections=[SectionSpec(b".text", other)]).build().bytes()))


def test_obsidium_exception_trick():
    code = bytes.fromhex("eb02aaaa e825000000 eb04aaaaaaaa eb01aa 8b54240c eb01aa 838 2b800000023".replace(" ", ""))
    data = PEBuilder(sections=[SectionSpec(b".text", code + b"\x90" * 32)]).build().bytes()
    assert "Obsidium" in _names(_detect(data))
    assert "Obsidium" in _names(detect_packer_compiler(parse_pe(data)))


# -- Rich header ---------------------------------------------------------------------

def test_rich_linker_entry_names_the_toolset():
    data = PEBuilder(rich=[(0x102, 30133, 1), (0x105, 30133, 9)]).build().bytes()
    msvc = _by_name(_detect(data), "Microsoft Visual C++")
    assert ("Rich header: Linker1400 build 30133, Visual Studio 2019 16.11 (MSVC 14.29.30133)") in msvc.evidence
    unknown = PEBuilder(rich=[(0x102, 65000, 1)]).build().bytes()
    assert "Rich header: Linker1400 build 65000" in _by_name(_detect(unknown), "Microsoft Visual C++").evidence


# -- .NET -------------------------------------------------------------------------------

@pytest.mark.parametrize(
    "strings, user_strings, name",
    [(["ConfusedByAttribute"], [], "ConfuserEx"), (["SmartAssembly.Attributes", "PoweredByAttribute"], [], "SmartAssembly"),
     (["DotfuscatorAttribute"], [], "Dotfuscator"), (["BabelObfuscatorAttribute"], [], "Babel Obfuscator"),
     (["<AgileDotNetRT>"], [], "Agile.NET"), (["ZYXDNGuarder"], [], "DNGuard"),
     ([], ["costura.costura.dll.compressed"], "Costura.Fody"), ([], ['Eziriz\'s ".NET Reactor"'], ".NET Reactor"),
     (["Costura", "AssemblyLoader"], [], "Costura.Fody")],
)
def test_dotnet_protectors(strings, user_strings, name):
    data = PEBuilder(clr=True, clr_strings=strings, clr_user_strings=user_strings).build().bytes()
    found = _by_name(_detect(data), name)
    assert found.category in ("protector", "bundler")
    assert ".NET assembly" in _names(_detect(data))


def test_dotnet_protector_names_without_a_valid_clr_header_do_not_count():
    data = PEBuilder(clr=True, clr_cb=0x10, clr_strings=["ConfusedByAttribute"]).build().bytes()
    names = _names(_detect(data))
    assert "ConfuserEx" not in names and ".NET assembly" not in names


def test_dotnet_il_patterns_and_versions():
    il = bytes.fromhex("0691066120AA00000061D29C0617580A")
    data = PEBuilder(clr=True, clr_strings=["InitializeArray", "GetString"],
                     sections=[SectionSpec(b".text", b"\x00" * 16 + il + b"ConfuserEx v1.6.0" + b"\x00" * 16)])
    names = _detect(data.build().bytes())
    assert "Obfuscar" in _names(names)
    assert "ConfuserEx version string v1.6.0" in _by_name(names, "ConfuserEx").evidence
    crypto = bytes.fromhex("0002201111000A20FFFFFF0028AABBCCDD2A")
    data = PEBuilder(clr=True, clr_strings=["AssemblyInfoAttribute"],
                     sections=[SectionSpec(b".text", b"\x00" * 8 + crypto + b"\x00" * 8)]).build().bytes()
    assert "Crypto Obfuscator" in _names(_detect(data))
    weird = "          "
    data = PEBuilder(clr=True, clr_strings=[weird], sections=[SectionSpec(b".text", b"fefef" + b"\x00" * 32)])
    assert "Eazfuscator.NET" in _names(_detect(data.build().bytes()))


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
    assert "AutoHotkey" in _names(found) and "IExpress" in _names(found)


@pytest.mark.parametrize(
    "key, value, name",
    [("Comments", "This installation was built with Inno Setup.", "Inno Setup"),
     ("FileDescription", "InstallShield (R) Setup Launcher", "InstallShield"),
     ("ProductName", "Setup Factory 9 Runtime", "Setup Factory"),
     ("SquirrelAwareVersion", "1", "Squirrel installer"),
     ("InternalName", "Wextract", "IExpress")],
)
def test_version_information_detections(key, value, name):
    data = PEBuilder(resources=[(16, 1, 1033, version_info_blob([(key, value)]))]).build().bytes()
    found = _by_name(_detect(data), name)
    assert found.evidence[0].startswith(f"version information {key} = ")


# -- overlay ----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "overlay, name",
    [(b"\x00\x00\x00\x00\xef\xbe\xad\xdeNullsoftInst", "NSIS"), (b"7z\xbc\xaf\x27\x1c" + b"\x00" * 16, "7-Zip SFX"),
     (b"Rar!\x1a\x07\x00" + b"\x00" * 8, "WinRAR SFX"), (b"PK\x03\x04" + b"\x00" * 16, "ZIP self-extractor"),
     (b"MSCF\x00\x00\x00\x00" + b"\x00" * 8, "CAB self-extractor"), (b"InstallShield data", "InstallShield")],
)
def test_overlay_detections(overlay, name):
    assert name in _names(_detect(PEBuilder(overlay=overlay).build().bytes()))


def test_overlay_versions_and_wix():
    data = PEBuilder(overlay=b"Inno Setup Setup Data (6.2.2)" + b"\x00" * 32).build().bytes()
    inno = _by_name(_detect(data), "Inno Setup")
    assert any("(version 6.2.2)" in text for text in inno.evidence)
    cookie = PYINSTALLER_MAGIC + struct.pack(">IIII", 100, 50, 10, 311) + b"python311.dll".ljust(64, b"\x00")
    pyinstaller = _by_name(_detect(PEBuilder(overlay=b"\x01" * 64 + cookie).build().bytes()), "PyInstaller")
    assert any("(Python 3.11)" in text for text in pyinstaller.evidence)
    wix = PEBuilder(sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b".wixburn", b"\x00" * 56, SCN_DATA)],
                    overlay=b"MSCF\x00\x00\x00\x00" + b"\x00" * 8).build().bytes()
    found = _detect(wix)
    assert "WiX Burn bootstrapper" in _names(found) and "CAB self-extractor" not in _names(found)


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
    assert "Free Pascal version string FPC 3.2.2" in _by_name(found, "Free Pascal").evidence
    assert "build string Electron 28.3.3 (Chrome 120.0.6099.291)" in _by_name(found, "Electron").evidence
    assert "cx_Freeze" in _names(found)


def test_dotnet_single_file_bundles():
    signature = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
    bundle = PEBuilder(sections=[SectionSpec(b".data", struct.pack("<Q", 0x123456) + signature, SCN_DATA)]).build()
    assert ".NET single-file bundle" in _names(_detect(bundle.bytes()))
    host = PEBuilder(sections=[SectionSpec(b".data", struct.pack("<Q", 0) + signature, SCN_DATA)]).build()
    assert ".NET application host" in _names(_detect(host.bytes()))


# -- UPX -----------------------------------------------------------------------------------

def _packheader(version: int = 13, file_format: int = 9, method: int = 8, valid: bool = True) -> bytes:
    body = bytearray(b"UPX!" + bytes([version, file_format, method, 9]) + b"\x01" * 23)
    checksum = sum(body[4:31]) % 251
    body.append(checksum if valid else (checksum + 1) % 251)
    return b"3.96\x00" + bytes(body)


def _upx_image(header: bytes, names=(b"UPX0", b"UPX1")) -> bytes:
    built = PEBuilder(sections=[SectionSpec(names[0], b"", SCN_RWX, virtual_size=0x4000, raw_size=0),
                                SectionSpec(names[1], UPX_STUB, SCN_RWX)], entry=(1, 0)).build()
    data = bytearray(built.data)
    data[0x1C0:0x1C0 + len(header)] = header  # in the headers, after the section table
    return bytes(data)


def test_upx_pack_header():
    data = _upx_image(_packheader())
    info = upx_info(parse_pe(data), data)
    assert (info.stub, info.sections, info.header, info.header_valid) == (True, True, True, True)
    assert (info.version, info.format, info.method, info.modified) == ("3.96", "win32/pe", "NRV2E", "")
    upx = _by_name(_detect(data), "UPX")
    assert "valid UPX! pack header (version 3.96, win32/pe, NRV2E)" in upx.evidence
    assert "UPX (modified)" not in _names(_detect(data))


def test_modified_upx_images():
    bad = _upx_image(_packheader(valid=False))
    assert _by_name(_detect(bad), "UPX (modified)").evidence == ("the UPX! pack header fails its checksum",)
    renamed = _upx_image(_packheader(), names=(b".text", b".data"))
    assert "were renamed" in _by_name(_detect(renamed), "UPX (modified)").evidence[0]
    odd = _upx_image(b"x" * 8 + _packheader(method=77, file_format=99)[5:])
    info = upx_info(parse_pe(odd), odd)
    assert info.method == "method 77" and info.format == "format 99" and info.version == ""
    stamp = _upx_image(b"$Id: UPX 4.02 Copyright" + b"\x00" * 8 + _packheader()[5:])
    assert upx_info(parse_pe(stamp), stamp).version == "4.02"
    assert upx_info(parse_pe(stamp), None).header is False


# -- user signatures --------------------------------------------------------------------------

def test_user_signatures():
    database = parse_user_database(
        "[My EP stub]\nsignature = 60 BE ?? ?? ?? ?? 8D BE\nep_only = true\n"
        "[Somewhere in the code]\nsignature = 57 83 CD FF\nep_only = false\n"
        "[Not present]\nsignature = 11 22 33 44\nep_only = false\n", "mine.txt")
    data = PEBuilder(sections=[SectionSpec(b".text", UPX_STUB)]).build().bytes()
    found = _detect(data, user_signatures=database)
    assert _by_name(found, "My EP stub").evidence == ("entry point matches a user signature from mine.txt",)
    assert _by_name(found, "Somewhere in the code").evidence == (
        "section .text contains a user signature from mine.txt",)
    assert _by_name(found, "My EP stub").category == "user"
    assert "Not present" not in _names(found)
    json_db = parse_user_database('{"signatures": [{"name": "Sec", "section": ".text"}, '
                                  '{"name": "Txt", "content": "8D BE", "category": "tool"}, '
                                  '{"name": "Code", "content": "W"}]}')
    found = _detect(data, user_signatures=json_db)
    assert _by_name(found, "Sec").evidence == ("section named .text matches a user signature from the user signature file",)
    assert "Txt" not in _names(found)  # content is a literal string, not a pattern
    assert _by_name(found, "Code").evidence == ("file contains a user signature from the user signature file",)
    headers_only = detect_packer_compiler(parse_pe(data), None, user_signatures=database)
    assert "My EP stub" in _names(headers_only) and "Somewhere in the code" not in _names(headers_only)


def test_borland_cpp_and_linker():
    code = b"\xeb\x10fb:C++HOOK\x90\xe9\x00\x00\x00\x00" + b"\x90" * 16
    data = PEBuilder(linker=(2, 25), sections=[SectionSpec(b".text", code, SCN_CODE)]).build().bytes()
    borland = _by_name(_detect(data), "Borland C++")
    assert "linker version 2.25 (Borland linker)" in borland.evidence
    assert "GCC (MinGW/Cygwin)" not in _names(_detect(data))
