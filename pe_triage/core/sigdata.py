"""The built-in signature tables used by :mod:`.signatures`.

Entry-point patterns are the published stub prologues of the respective
packers and compiler start-up routines (as collected in the public PEiD
``userdb.txt`` and Detect It Easy databases); every pattern names the
machine it applies to.  Section names come from public lists of packer and
installer section names, the strings from the runtimes and tools themselves.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from .patterns import BytePattern

__all__ = [
    "CATEGORY_PACKER",
    "CATEGORY_PROTECTOR",
    "CATEGORY_COMPILER",
    "CATEGORY_INSTALLER",
    "CATEGORY_BUNDLER",
    "CATEGORY_TOOL",
    "CATEGORY_USER",
    "CATEGORIES",
    "DELPHI",
    "BORLAND_CPP",
    "GCC_NAME",
    "MSVC",
    "DOTNET",
    "TINY_C",
    "DIGITAL_MARS",
    "GHC",
    "INTEL_CPP",
    "NIM",
    "EntrySignature",
    "SectionSignature",
    "Marker",
    "ENTRY_SIGNATURES",
    "SECTION_SIGNATURES",
    "CONTENT_MARKERS",
    "DOTNET_MARKERS",
    "VERSION_INFO_MARKERS",
]

CATEGORY_PACKER = "packer"
CATEGORY_PROTECTOR = "protector"
CATEGORY_COMPILER = "compiler"
CATEGORY_INSTALLER = "installer"
CATEGORY_BUNDLER = "bundler"
CATEGORY_TOOL = "tool"
CATEGORY_USER = "user"
CATEGORIES: Tuple[str, ...] = (
    CATEGORY_PACKER, CATEGORY_PROTECTOR, CATEGORY_COMPILER, CATEGORY_INSTALLER, CATEGORY_BUNDLER, CATEGORY_TOOL,
    CATEGORY_USER,
)

DELPHI = "Delphi / C++Builder"
BORLAND_CPP = "Borland C++"
GCC_NAME = "GCC (MinGW/Cygwin)"
MSVC = "Microsoft Visual C++"
DOTNET = ".NET assembly"
TINY_C = "Tiny C"
DIGITAL_MARS = "Digital Mars C/C++"
GHC = "GHC (Haskell)"
INTEL_CPP = "Intel C++"
NIM = "Nim"
X86 = "x86"
X64 = "x64"


@dataclass(frozen=True)
class EntrySignature:
    """A byte pattern compared at the entry point (``machine`` None: any machine).

    ``version`` names the release range of the tool that writes this stub
    variant (for tools that embed no version string of their own).
    """

    name: str
    category: str
    confidence: float
    pattern: BytePattern
    description: str
    machine: Optional[str] = X86
    version: str = ""


@dataclass(frozen=True)
class SectionSignature:
    name: str
    category: str
    confidence: float
    section_names: Tuple[str, ...]


@dataclass(frozen=True)
class Marker:
    """A literal byte string; ``scope`` is ``file``, ``headers`` (before the first section) or ``overlay``."""

    needle: bytes
    name: str
    category: str
    confidence: float
    description: str
    scope: str = "file"

    @property
    def headers_only(self) -> bool:
        return self.scope == "headers"


def _e(name: str, category: str, confidence: float, pattern: str, description: str,
       machine: Optional[str] = X86, version: str = "") -> EntrySignature:
    return EntrySignature(name, category, confidence, BytePattern.parse(pattern), description, machine, version)


P, R, C = CATEGORY_PACKER, CATEGORY_PROTECTOR, CATEGORY_COMPILER

ENTRY_SIGNATURES: Tuple[EntrySignature, ...] = (
    # -- packers ---------------------------------------------------------------
    _e("UPX", P, 0.9, "60 BE ?? ?? ?? ?? 8D BE", "UPX x86 stub (pushad; mov esi, imm32; lea edi, [esi+disp32])"),
    _e("UPX", P, 0.9, "80 7C 24 08 01 0F 85 ?? ?? ?? ?? 60 BE ?? ?? ?? ?? 8D BE",
       "UPX x86 DLL stub (cmp byte [esp+8], 1; jnz; pushad; mov esi; lea edi)"),
    _e("UPX", P, 0.85, "53 56 57 55 48 8D 35 ?? ?? ?? ?? 48 8D BE ?? ?? ?? ??",
       "UPX x64 stub (push rbx, rsi, rdi, rbp; lea rsi, [rip+disp32]; lea rdi, [rsi+disp32])", X64),
    _e("UPX", P, 0.8, "80 FA 01 0F 85 ?? ?? ?? ?? 53 56 57 55 48 8D 35",
       "UPX x64 DLL stub (cmp dl, 1; jnz; push rbx, rsi, rdi, rbp; lea rsi)", X64),
    _e("ASPack", P, 0.9, "60 E8 03 00 00 00 E9 EB 04 5D 45 55 C3 E8 01",
       "ASPack 2.1x entry stub (ASProtect SKE 2.x DLLs use the same stub)", version="2.12-2.42"),
    _e("ASPack", P, 0.85, "60 E8 02 00 00 00 EB 09 5D 55 81 ED", "ASPack 2.11b/c entry stub", version="2.11b-2.11d"),
    _e("ASPack", P, 0.85, "60 E8 02 00 00 00 CD 20 E8 00 00 00 00 5E 2B C9 58 74 02", "ASPack 2.11d entry stub",
       version="2.11d"),
    _e("ASPack", P, 0.85, "60 E8 70 05 00 00 EB 4C", "ASPack 2.000 entry stub", version="2.000"),
    _e("ASPack", P, 0.85, "60 E8 72 05 00 00 EB", "ASPack 2.001 entry stub", version="2.001-2.1"),
    _e("ASPack", P, 0.75, "60 E8 00 00 00 00 5D 81 ED ?? ?? ?? ?? B8 ?? ?? ?? ?? 03 C5 2B 85", "ASPack 1.0x entry stub",
       version="1.00b-1.07b"),
    _e("MPRESS", P, 0.85, "60 E8 00 00 00 00 58 05 ?? ?? ?? ?? 8B 30 03 F0 2B C0 8B FE 66 AD C1 E0 0C",
       "MPRESS x86 entry stub"),
    _e("MPRESS", P, 0.8, "57 56 53 51 52 41 50 48 8D 05 ?? ?? ?? ?? 48 8B 30 48 03 F0", "MPRESS x64 entry stub", X64),
    _e("PECompact", P, 0.9,
       "B8 ?? ?? ?? ?? 50 64 FF 35 00 00 00 00 64 89 25 00 00 00 00 33 C0 89 08 50 45 43 6F 6D 70 61 63 74 32",
       "PECompact 2.x/3.x entry stub (SEH frame followed by the string 'PECompact2')", version="3.02.2 or 3.03.21 beta"),
    _e("PECompact", P, 0.9, "B8 ?? ?? ?? ?? 50 64 FF 35 00 00 00 00 64 89 25 00 00 00 00 33 C0 89 08 50 45 43 32 00",
       "PECompact 2.x slim-loader stub (SEH frame followed by 'PEC2')", version="2.x"),
    _e("PECompact", P, 0.85, "EB 06 68 ?? ?? ?? ?? C3 9C 60 E8 02 ?? ?? ?? 33 C0 8B C4 83 C0 04 93 8B E3 8B 5B FC 81 EB",
       "PECompact 1.68-1.84 entry stub (jmp; push imm32; ret; pushfd; pushad)", version="1.68-1.84"),
    _e("FSG", P, 0.9, "87 25 ?? ?? ?? ?? 61 94 55 A4 B6 80 FF 13", "FSG 2.0 entry stub"),
    _e("FSG", P, 0.9, "BE ?? ?? ?? ?? AD 93 AD 97 AD 56 96 B2 80 A4 B6 80 FF 13 73", "FSG 1.3x entry stub"),
    _e("FSG", P, 0.85, "BB ?? ?? ?? ?? BF ?? ?? ?? ?? BE ?? ?? ?? ?? 53 E8 0A 00 00 00 02 D2 75 05 8A 16 46 12 D2 C3",
       "FSG 1.0-1.1 entry stub"),
    _e("MEW", P, 0.75, "E9 ?? ?? ?? FF 0C ?? 00 00 00 00 00 00 00 00 00", "MEW 11 SE entry stub (jmp back, then 0C)"),
    _e("MEW", P, 0.6, "33 C0 E9 ?? ?? FF FF", "MEW 10 entry stub (xor eax, eax; jmp back)"),
    _e("Upack", P, 0.9, "BE ?? ?? ?? ?? AD 8B F8 95 A5 33 C0 33 C9 AB 48 AB F7 D8", "Upack 0.1x-0.2x entry stub"),
    _e("Upack", P, 0.85, "BE ?? ?? ?? ?? AD 8B F8 95 AD 91 F3 A5 AD", "Upack 0.24-0.31 entry stub"),
    _e("Upack", P, 0.85, "6A 07 BE ?? ?? ?? ?? AD 8B F8 59 95 F3 A5", "Upack 0.22-0.23 entry stub"),
    _e("Upack", P, 0.85, "BE ?? ?? ?? ?? AD 50 FF 76 34 EB 7C 48 01", "Upack 0.36-0.399 entry stub"),
    _e("Upack", P, 0.85, "60 E8 09 00 00 00 ?? ?? ?? ?? E9 06 02 00 00 33 C9 5E 87 0E", "Upack 0.28-0.399 DLL stub"),
    _e("NsPack", P, 0.85, "9C 60 E8 00 00 00 00 5D B8 07 00 00 00 2B E8 8D B5", "NsPack 2.x/3.0 entry stub"),
    _e("NsPack", P, 0.8, "9C 60 E8 00 00 00 00 5D 83 ED 07 8D", "NsPack 3.1-3.7 entry stub"),
    _e("NsPack", P, 0.75, "9C 60 E8 00 00 00 00 5D B8 ?? ?? ?? ?? 2D ?? ?? ?? ??", "NsPack 1.x entry stub"),
    _e("Petite", P, 0.85, "B8 ?? ?? ?? ?? 68 ?? ?? ?? ?? 64 FF 35 00 00 00 00 64 89 25 00 00 00 00 66 9C 60 50",
       "Petite 2.1/2.2 entry stub"),
    _e("Petite", P, 0.75, "B8 ?? ?? ?? ?? 66 9C 60 50", "Petite 1.4-2.x entry stub (mov eax; pushfw; pushad; push eax)"),
    _e("Petite", P, 0.85, "66 9C 60 E8 CA 00 00 00 03 00 04 00 05 00 06 00", "Petite 1.2 entry stub"),
    _e("RLPack", P, 0.85, "60 E8 00 00 00 00 8B 2C 24 83 C4 04", "RLPack entry stub"),
    _e("RLPack", P, 0.85, "80 7C 24 08 01 0F 85 ?? ?? ?? ?? 60 E8 00 00 00 00 8B 2C 24 83 C4 04", "RLPack DLL stub"),
    _e("WWPack32", P, 0.85, "53 55 8B E8 33 DB EB 60 0D 0A 0D 0A 57 57 50 61 63 6B 33 32",
       "WWPack32 1.x stub (jumps over the text 'WWPack32')"),
    _e("PEBundle", P, 0.8, "9C 60 E8 02 ?? ?? ?? 33 C0 8B C4 83 C0 04 93 8B E3 8B 5B FC 81 EB", "PEBundle 0.2-3.x stub"),
    _e("Shrinker", P, 0.7, "55 8B EC 56 57 75 ?? 68 00 01 00 00 E8", "Shrinker 3.x entry stub"),
    _e("MaskPE", P, 0.8, "B8 18 00 00 00 64 8B 18 83 C3 30 C3 40 3E 0F B6 00 C1 E0 ?? 83 C0 ?? 36 01 04 24 C3",
       "MaskPE 2.0 entry stub"),
    _e("EPack", P, 0.6, "60 68 ?? ?? ?? ?? B8 ?? ?? ?? ?? FF 10", "!EP (EXE Pack) 1.0 entry stub"),
    _e("kkrunchy", P, 0.85, "BD 08 ?? ?? 00 C7 45 00 ?? ?? ?? 00 FF 4D 08 C6 45 0C 05 8D 7D 14 31 C0 B4 04 89 C1 F3 AB BF",
       "kkrunchy 0.23 entry stub"),
    _e("kkrunchy", P, 0.8, "BD ?? ?? ?? ?? C7 45 00 ?? ?? ?? 00 B8 ?? ?? ?? 00 89 45 04 89 45 54 50 C7 45 10",
       "kkrunchy 0.23 alpha 2 entry stub"),
    _e("Crinkler", P, 0.85, "B8 00 00 42 00 31 DB 43 EB 58", "Crinkler 0.3-0.4 entry stub"),
    _e("Crinkler", P, 0.85, "B9 ?? ?? ?? ?? 01 C0 68 ?? ?? ?? ?? 6A 00 58 50 6A 00 5F 48 5D BB 03 00 00 00 BE ?? ?? ?? ?? E9",
       "Crinkler 0.1-0.2 entry stub"),
    _e("MoleBox", P, 0.8, "E8 00 00 00 00 60 E8 4F 00 00 00", "MoleBox 2.x entry stub"),
    _e("PEShield", R, 0.85, "60 E8 ?? ?? ?? ?? 41 4E 41 4B 49 4E 5D 83 ED 06 EB 02 EA 04",
       "PE-SHiELD 0.2 entry stub (contains the text 'ANAKIN')"),
    # -- protectors ------------------------------------------------------------
    _e("ASProtect", R, 0.85, "68 01 ?? ?? ?? E8 01 00 00 00 C3 C3", "ASProtect 1.2x-2.x entry stub (push; call; ret; ret)"),
    _e("ASProtect", R, 0.85, "60 E8 01 00 00 00 90 5D 81 ED ?? ?? ?? ?? BB ?? ?? ?? ?? 03 DD 2B 9D",
       "ASProtect 1.0 entry stub"),
    _e("ASProtect", R, 0.8, "90 60 E8 03 00 00 00 E9 EB 04 5D 45 55 C3 E8 01 00 00 00 EB 5D BB ED FF FF FF 03 DD 81 EB",
       "ASProtect SKE 2.x entry stub (nop before the ASPack-style stub)"),
    _e("Themida/WinLicense", R, 0.9,
       "B8 ?? ?? ?? ?? 60 0B C0 74 68 E8 00 00 00 00 58 05 53 00 00 00 80 38 E9 75 13 61 EB 45",
       "Themida/WinLicense 1.8-2.x entry stub", version="1.8.x-1.9.x"),
    _e("Themida/WinLicense", R, 0.9, "B8 ?? ?? ?? ?? 60 0B C0 74 58 E8 00 00 00 00 58 05 ?? 00 00 00 80 38 E9 75",
       "Themida/WinLicense 1.0-1.8 entry stub", version="1.0.x-1.8.0"),
    _e("Themida/WinLicense", R, 0.75, "8B C5 8B D4 60 E8 00 00 00 00 5D 81 ED", "Themida 1.0-1.2 entry stub",
       version="1.x (no compression, SecureEngine)"),
    _e("Themida/WinLicense", R, 0.85, "83 EC 04 50 53 E8 01 00 00 00 CC 58 8B D8 40",
       "Themida/WinLicense 2.0-2.1 entry stub (sub esp, 4; push eax, ebx; call over int3; pop eax)",
       version="2.0.1.0-2.1.8.0"),
    _e("Themida/WinLicense", R, 0.85,
       "83 EC 04 50 53 E8 01 00 00 00 CC 58 89 C3 40 2D ?? ?? ?? ?? 2D ?? ?? ?? ?? 05 ?? ?? ?? ?? 80 3B CC 75 ?? C6 03 00",
       "Themida/WinLicense 2.x entry stub (call over int3; checks the int3 byte)", version="2.x"),
    _e("Themida/WinLicense", R, 0.85,
       "48 83 EC 08 50 53 E8 01 00 00 00 CC 58 48 89 C3 48 FF C0 48 2D ?? ?? ?? ?? 48 2D ?? ?? ?? ?? 48 05 ?? ?? ?? ?? "
       "80 3B CC 75 ?? C6 03 00",
       "Themida/WinLicense 2.x x64 entry stub (call over int3; checks the int3 byte)", X64, version="2.x"),
    _e("EXECryptor", R, 0.85,
       "E8 ?? ?? ?? ?? 05 ?? ?? ?? ?? FF E0 E8 ?? ?? ?? ?? 05 ?? ?? ?? ?? FF E0 E8 04 00 00 00 FF FF FF FF 5E C3",
       "EXECryptor 2.2-2.4 entry stub"),
    _e("EXECryptor", R, 0.85, "55 8B EC 83 C4 F4 56 57 53 BE ?? ?? ?? ?? B8 00 00 ?? ?? 89 45 FC 89 C2 8B 46 0C 09 C0 0F 84",
       "EXECryptor 2.0/2.1 entry stub"),
    _e("EXECryptor", R, 0.8, "E8 24 00 00 00 8B 4C 24 0C C7 01 17 00 01 00 C7 81", "EXECryptor 1.x entry stub (SEH trick)"),
    _e("Armadillo", R, 0.9,
       "60 E8 00 00 00 00 5D 50 51 0F CA F7 D2 9C F7 D2 0F CA EB 0F B9 EB 0F B8 EB 07 B9 EB 0F 90 EB 08 FD EB 0B F2 EB",
       "Armadillo 3.x-5.x entry stub"),
    _e("Armadillo", R, 0.9,
       "60 E8 00 00 00 00 5D 50 51 EB 0F ?? EB 0F ?? EB 07 ?? EB 0F ?? EB 08 FD EB 0B F2 EB F5 EB F6 F2 EB 08 FD EB E9",
       "Armadillo 3.0-3.7 entry stub"),
    _e("Yoda's Crypter", R, 0.8, "55 8B EC 53 56 57 60 E8 00 00 00 00 5D 81 ED ?? ?? ?? ?? B9 ?? ?? ?? ?? 81 E9 ?? ?? ?? ?? 8B D5 81 C2",
       "yoda's Crypter 1.x entry stub"),
    _e("Yoda's Protector", R, 0.85, "E8 03 00 00 00 EB 01 ?? BB 55 00 00 00 E8 03 00 00 00 EB 01 ?? E8",
       "yoda's Protector 1.02-1.03 entry stub"),
    _e("Yoda's Protector", R, 0.8, "55 8B EC 53 56 57 60 E8 00 00 00 00 5D 81 ED ?? ?? ?? ?? E8 03 00 00 00 EB 01",
       "yoda's Protector 1.0 entry stub"),
    _e("SVKP", R, 0.85, "60 E8 00 00 00 00 5D 81 ED 06 00 00 00 EB 05 B8 ?? ?? ?? ?? 64 A0 23 00 00 00",
       "SVKP 1.3x-1.4x entry stub"),
    _e("tElock", R, 0.85, "C1 EE 00 66 8B C9 EB 01 EB 60 EB 01 EB 9C E8 00 00 00 00 5E 83 C6",
       "tElock 0.4x-0.5x entry stub"),
    _e("tElock", R, 0.7, "E9 ?? ?? FF FF 00 00 00 ?? ?? ?? ?? ?? ?? ?? 00 00 00 00 00 00 00 00 00",
       "tElock 0.9x-1.0 entry stub (jmp back over an import table)"),
    _e("Enigma Protector", R, 0.65, "60 E8 00 00 00 00 5D 83 ED 06 81 ED", "Enigma Protector 1.0x-1.2 entry stub"),
    _e("Enigma Protector", R, 0.65, "60 E8 00 00 00 00 5D 83 C5 FA 81 ED", "Enigma Protector 1.1x entry stub"),
    # -- compiler start-up code -------------------------------------------------
    _e(MSVC, C, 0.3, "E8 ?? ?? ?? ?? E9 ?? ?? ?? ??",
       "MSVC 2005+ x86 mainCRTStartup (call __security_init_cookie; jmp __tmainCRTStartup)"),
    _e(MSVC, C, 0.4, "55 8B EC 83 7D 0C 01 75 05 E8 ?? ?? ?? ?? FF 75 10 FF 75 0C FF 75 08 E8 ?? ?? ?? ?? 83 C4 0C 5D C2 0C 00",
       "MSVC 2015+ x86 _DllMainCRTStartup"),
    _e(MSVC, C, 0.4, "8B FF 55 8B EC 83 7D 0C 01 75 05 E8 ?? ?? ?? ?? 5D E9", "MSVC 2008-2013 x86 _DllMainCRTStartup"),
    _e(MSVC, C, 0.35, "48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 E9",
       "MSVC x64 mainCRTStartup (sub rsp, 28h; call __security_init_cookie; add rsp, 28h; jmp)", X64),
    _e(MSVC, C, 0.35, "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 49 8B F8 8B DA 48 8B F1 83 FA 01 75 05 E8",
       "MSVC 2015+ x64 _DllMainCRTStartup", X64),
    _e(MSVC, C, 0.4, "6A ?? 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? BF 94 00 00 00 8B C7 E8", "MSVC 7.x x86 WinMainCRTStartup"),
    _e(MSVC, C, 0.4, "55 8B EC 6A FF 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 25 00 00 00 00 83 EC 58 53 56 57 89 65 E8",
       "MSVC 6 x86 WinMainCRTStartup (Armadillo 4 imitates it)"),
    _e(DELPHI, C, 0.45, "55 8B EC 83 C4 F0 B8 ?? ?? ?? ?? E8", "Delphi entry point (push ebp; mov ebp, esp; add esp, -10h; mov eax)"),
    _e(BORLAND_CPP, C, 0.85, "EB 10 66 62 3A 43 2B 2B 48 4F 4F 4B 90 E9",
       "Borland C++ entry point (jumps over the text 'fb:C++HOOK')"),
    _e(BORLAND_CPP, C, 0.6, "A1 ?? ?? ?? ?? C1 E0 02 A3 ?? ?? ?? ?? 57 51 33 C0 BF", "Borland C++ for Win32 entry point"),
    _e(GCC_NAME, C, 0.45, "55 89 E5 83 EC 08 C7 04 24 ?? 00 00 00 FF 15 ?? ?? ?? ?? E8",
       "MinGW GCC 3.x entry point (push ebp; mov ebp, esp; call [__set_app_type])"),
    _e("Watcom C/C++", C, 0.85, "E9 ?? ?? ?? ?? ?? ?? ?? ?? 57 41 54 43 4F 4D", "Watcom entry point (jmp over the text 'WATCOM')"),
    _e("LCC-Win32", C, 0.7, "64 A1 ?? ?? ?? ?? 55 89 E5 6A ?? 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 50 64 89 ?? ?? ?? ?? ?? 83 EC ?? 53 56 57 89",
       "LCC-Win32 1.x entry point"),
    _e("PureBasic", C, 0.75, "68 ?? ?? 00 00 68 00 00 00 00 68 ?? ?? ?? 00 E8 ?? ?? ?? 00 83 C4 0C 68 00 00 00 00 E8 ?? ?? ?? 00 A3",
       "PureBasic 4-6 x86 entry point"),
    _e("PureBasic", C, 0.75, "48 83 EC ?? 49 C7 C0 ?? ?? ?? ?? 48 31 D2 48 B9 ?? ?? ?? ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 31 C9 E8",
       "PureBasic 4-6 x64 entry point", X64),
    _e("Free Pascal", C, 0.7, "55 89 E5 C6 05 ?? ?? ?? ?? 00 E8 ?? ?? ?? ?? 6A 00 64 FF 35 00 00 00 00 89 E0 A3",
       "Free Pascal 2.x x86 entry point"),
    _e(TINY_C, C, 0.6, "55 89 E5 81 EC ?? ?? ?? ?? 90 8D 45 ?? 50 E8 ?? ?? ?? ?? 83 C4 ?? B8 ?? ?? ?? ?? 89 45 ?? "
       "B8 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4",
       "Tiny C x86 start-up code (sub esp, imm32; nop: tcc's prologue; __getmainargs call)"),
    _e(TINY_C, C, 0.6, "55 48 89 E5 48 81 EC ?? ?? ?? ?? B8 ?? ?? ?? ?? 89 45 ?? B8 ?? ?? ?? ?? 49 89 C2 4C 89 D1 E8",
       "Tiny C x64 start-up code (sub rsp, imm32: tcc's prologue)", X64),
    _e(TINY_C, C, 0.4, "55 89 E5 81 EC ?? ?? ?? ?? 90 E8", "Tiny C x86 prologue (sub esp, imm32; nop; call)"),
    _e(DIGITAL_MARS, C, 0.5, "55 8B EC 64 8B 15 ?? ?? ?? ?? 6A FF 68",
       "Digital Mars C/C++ entry point (push ebp; mov ebp, esp; mov edx, fs:[...]; push -1; push)"),
)

del P, R, C


def _s(name: str, category: str, confidence: float, *names: str) -> SectionSignature:
    return SectionSignature(name, category, confidence, tuple(names))


SECTION_SIGNATURES: Tuple[SectionSignature, ...] = (
    _s("UPX", CATEGORY_PACKER, 0.8, "UPX0", "UPX1", "UPX2", "UPX3", ".UPX0", ".UPX1", ".UPX2"),
    _s("ASPack", CATEGORY_PACKER, 0.8, ".aspack", "ASPack"),
    _s("MPRESS", CATEGORY_PACKER, 0.85, ".MPRESS1", ".MPRESS2"),
    _s("Themida/WinLicense", CATEGORY_PROTECTOR, 0.85, ".themida", "Themida", ".winlice"),
    _s("VMProtect", CATEGORY_PROTECTOR, 0.85, ".vmp0", ".vmp1", ".vmp2"),
    _s("Enigma Protector", CATEGORY_PROTECTOR, 0.85, ".enigma1", ".enigma2"),
    _s("NsPack", CATEGORY_PACKER, 0.85, ".nsp0", ".nsp1", ".nsp2", "nsp0", "nsp1", "nsp2"),
    _s("PECompact", CATEGORY_PACKER, 0.7, "PEC2", "PEC2TO", "PEC2MO", "pec", "pec1", "pec2", "pec3", "pec4", "pec5",
       "pec6"),
    _s("Petite", CATEGORY_PACKER, 0.8, ".petite"),
    _s("RLPack", CATEGORY_PACKER, 0.8, ".RLPack"),
    _s("MEW", CATEGORY_PACKER, 0.7, "MEW"),
    _s("Upack", CATEGORY_PACKER, 0.8, ".Upack", ".ByDwing"),
    _s("kkrunchy", CATEGORY_PACKER, 0.8, "kkrunchy"),
    _s("PELock", CATEGORY_PROTECTOR, 0.8, "PELOCKnt"),
    _s("Perplex PE-Protector", CATEGORY_PROTECTOR, 0.8, ".perplex"),
    _s("Yoda's Protector", CATEGORY_PROTECTOR, 0.8, ".yP", ".y0da"),
    _s("SVKP", CATEGORY_PROTECTOR, 0.8, ".svkp"),
    _s("WWPack32", CATEGORY_PACKER, 0.8, ".WWPACK", ".WWP32"),
    _s("Shrinker", CATEGORY_PACKER, 0.8, ".shrink1", ".shrink2", ".shrink3"),
    _s("Simple Pack", CATEGORY_PACKER, 0.7, ".spack"),
    _s("MaskPE", CATEGORY_PACKER, 0.8, ".MaskPE"),
    _s("NeoLite", CATEGORY_PACKER, 0.8, ".neolite", ".neolit"),
    _s("PEShield", CATEGORY_PROTECTOR, 0.8, "PESHiELD"),
    _s("ProCrypt", CATEGORY_PACKER, 0.8, "ProCrypt"),
    _s("RPCrypt", CATEGORY_PACKER, 0.8, ".RPCrypt", "RCryptor"),
    _s("StarForce", CATEGORY_PROTECTOR, 0.8, ".sforce3"),
    _s("VProtect", CATEGORY_PROTECTOR, 0.8, "VProtect"),
    _s("EPack", CATEGORY_PACKER, 0.8, "!EPack"),
    _s("PEBundle", CATEGORY_PACKER, 0.8, "pebundle", "PEBundle"),
    _s(".NET Reactor", CATEGORY_PROTECTOR, 0.85, ".reacto"),
    _s("WinZip Self-Extractor", CATEGORY_INSTALLER, 0.8, "_winzip_"),
    _s("Gentee Installer", CATEGORY_INSTALLER, 0.7, ".gentee"),
    _s("WiX Burn bootstrapper", CATEGORY_INSTALLER, 0.95, ".wixburn"),
    _s("NSIS", CATEGORY_INSTALLER, 0.8, ".ndata"),
    _s("Wise Installer", CATEGORY_INSTALLER, 0.9, ".WISE"),
    _s("D (DMD/LDC)", CATEGORY_COMPILER, 0.6, ".minfo", "._deh"),
    _s("ImpREC (rebuilt imports)", CATEGORY_TOOL, 0.6, ".mackt"),
)

B, I = CATEGORY_BUNDLER, CATEGORY_INSTALLER

CONTENT_MARKERS: Tuple[Marker, ...] = (
    Marker(b"UPX!", "UPX", CATEGORY_PACKER, 0.6, "UPX! pack header in the PE headers", "headers"),
    Marker(b"\xff Go buildinf:", "Go", CATEGORY_COMPILER, 0.9, "Go build-info header"),
    Marker(b"\xff Go build ID: \"", "Go", CATEGORY_COMPILER, 0.9, "Go build ID"),
    Marker(b"runtime.main\x00", "Go", CATEGORY_COMPILER, 0.5, "Go runtime function name runtime.main"),
    Marker(b"SysInit", DELPHI, CATEGORY_COMPILER, 0.5, "Delphi unit name SysInit"),
    Marker(b"GCC: (", GCC_NAME, CATEGORY_COMPILER, 0.8, "GCC version string"),
    Marker(b"Mingw-w64 runtime failure", GCC_NAME, CATEGORY_COMPILER, 0.8, "MinGW-w64 runtime message"),
    Marker(b"RUST_BACKTRACE", "Rust", CATEGORY_COMPILER, 0.8, "Rust runtime variable RUST_BACKTRACE"),
    Marker(b"called `Option::unwrap()` on a `None` value", "Rust", CATEGORY_COMPILER, 0.8, "Rust panic message"),
    Marker(b"called `Result::unwrap()` on an `Err` value", "Rust", CATEGORY_COMPILER, 0.8, "Rust panic message"),
    Marker(b"fatal.nim", NIM, CATEGORY_COMPILER, 0.8, "Nim runtime source name fatal.nim"),
    Marker(b"io.nim\x00", NIM, CATEGORY_COMPILER, 0.7, "Nim runtime source name io.nim"),
    Marker(b"NimMain", NIM, CATEGORY_COMPILER, 0.6, "Nim start-up function name NimMain"),
    Marker(b".nim.c", NIM, CATEGORY_COMPILER, 0.7, "Nim-generated C source name (*.nim.c, such as @psystem.nim.c)"),
    Marker(b"SIGSEGV: Illegal storage access. (Attempt to read from nil?)", NIM, CATEGORY_COMPILER, 0.85,
           "Nim runtime message for SIGSEGV"),
    Marker(b" [(\"GHC RTS\", \"YES\")", GHC, CATEGORY_COMPILER, 0.95, "GHC runtime information table (+RTS --info)"),
    Marker(b"Use hs_init_with_rtsopts() to enable them.", GHC, CATEGORY_COMPILER, 0.9,
           "GHC runtime message about disabled RTS options"),
    Marker(b"Link with -rtsopts to enable them.", GHC, CATEGORY_COMPILER, 0.9,
           "GHC runtime message about disabled RTS options"),
    Marker(b"Intel(R) C++ Compiler for ", INTEL_CPP, CATEGORY_COMPILER, 0.9, "Intel C++ compiler banner"),
    Marker(b"Please verify that both the operating system and the processor support Intel(R) ", INTEL_CPP,
           CATEGORY_COMPILER, 0.7, "Intel compiler CPU-dispatch message (libirc; Intel Fortran links it too)"),
    Marker(b"Z\x00I\x00G\x00_\x00D\x00E\x00B\x00U\x00G\x00_\x00C\x00O\x00L\x00O\x00R\x00", "Zig", CATEGORY_COMPILER,
           0.85, "Zig runtime variable ZIG_DEBUG_COLOR"),
    Marker(b"This program will continue, but will not operate when using DMD ", "D (DMD/LDC)", CATEGORY_COMPILER,
           0.9, "DMD runtime message"),
    Marker(b"WATCOM C/C++32 Run-Time system", "Watcom C/C++", CATEGORY_COMPILER, 0.9, "Watcom run-time copyright"),
    Marker(b"Open Watcom", "Watcom C/C++", CATEGORY_COMPILER, 0.7, "Open Watcom copyright"),
    Marker(b"Borland C++ - Copyright", BORLAND_CPP, CATEGORY_COMPILER, 0.9, "Borland C++ run-time copyright"),
    Marker(b"fb:C++HOOK", BORLAND_CPP, CATEGORY_COMPILER, 0.9, "Borland C++ hook marker fb:C++HOOK"),
    Marker(b"MEI\x0c\x0b\x0a\x0b\x0e", "PyInstaller", B, 0.9, "PyInstaller archive cookie"),
    Marker(b"\xef\xbe\xad\xdeNullsoftInst", "NSIS", I, 0.9, "NSIS installer header"),
    Marker(b"AU3!EA06", "AutoIt", B, 0.9, "compiled AutoIt v3 script (AU3!EA06)"),
    Marker(b"AU3!EA05", "AutoIt", B, 0.9, "compiled AutoIt v3 script (AU3!EA05)"),
    Marker(b"Inno Setup Setup Data (", "Inno Setup", I, 0.9, "Inno Setup setup data header"),
    Marker(b"rDlPtS", "Inno Setup", I, 0.85, "Inno Setup loader offset table (rDlPtS)"),
    Marker(b";!@Install@!UTF-8!", "7-Zip SFX", I, 0.9, "7-Zip SFX configuration block"),
    Marker(b"Wise Installation Wizard", "Wise Installer", I, 0.85, "Wise installer text"),
    Marker(b"Smart Install Maker", "Smart Install Maker", I, 0.7, "Smart Install Maker text"),
    Marker(b"__nuitka_version__\x00", "Nuitka", B, 0.9, "Nuitka version attribute name"),
    Marker(b"NUITKA_ONEFILE_PARENT", "Nuitka", B, 0.85, "Nuitka onefile bootstrap variable"),
    Marker(b"PY2EXE_VERBOSE", "py2exe", B, 0.8, "py2exe run-time variable PY2EXE_VERBOSE"),
    Marker(b"NODE_SEA_BLOB", "Node.js single executable", B, 0.9, "Node.js SEA blob name"),
    Marker(b"pkg/prelude/bootstrap.js", "pkg (Node.js)", B, 0.9, "vercel/pkg bootstrap path"),
    Marker(b"<nexe~~sentinel>", "nexe (Node.js)", B, 0.9, "nexe sentinel"),
    Marker(b"electron.asar", "Electron", B, 0.6, "Electron archive name electron.asar"),
    Marker(b">\x00A\x00U\x00T\x00O\x00H\x00O\x00T\x00K\x00E\x00Y\x00 \x00S\x00C\x00R\x00I\x00P\x00T\x00<\x00", "AutoHotkey",
           B, 0.9, "compiled AutoHotkey script resource name"),
    Marker(b"SquirrelTemp", "Squirrel installer", I, 0.6, "Squirrel temporary folder name"),
)

# strings in the .NET metadata #Strings heap (identifiers) or, UTF-16 encoded, in the #US heap
DOTNET_MARKERS: Tuple[Marker, ...] = (
    Marker(b"ConfusedByAttribute", "ConfuserEx", CATEGORY_PROTECTOR, 0.95, "attribute ConfusedByAttribute"),
    Marker(b"SmartAssembly.Attributes", "SmartAssembly", CATEGORY_PROTECTOR, 0.95, "namespace SmartAssembly.Attributes"),
    Marker(b"PoweredByAttribute", "SmartAssembly", CATEGORY_PROTECTOR, 0.8, "attribute PoweredByAttribute"),
    Marker(b"DotfuscatorAttribute", "Dotfuscator", CATEGORY_PROTECTOR, 0.95, "attribute DotfuscatorAttribute"),
    Marker(b"BabelObfuscatorAttribute", "Babel Obfuscator", CATEGORY_PROTECTOR, 0.95, "attribute BabelObfuscatorAttribute"),
    Marker(b"BabelAttribute", "Babel Obfuscator", CATEGORY_PROTECTOR, 0.8, "attribute BabelAttribute"),
    Marker(b"ObfuscatedByAgileDotNetAttribute", "Agile.NET", CATEGORY_PROTECTOR, 0.95,
           "attribute ObfuscatedByAgileDotNetAttribute"),
    Marker(b"<AgileDotNetRT>", "Agile.NET", CATEGORY_PROTECTOR, 0.95, "runtime type <AgileDotNetRT>"),
    Marker(b"AgileDotNetRT", "Agile.NET", CATEGORY_PROTECTOR, 0.9, "runtime library AgileDotNetRT"),
    Marker(b"ZYXDNGuarder", "DNGuard", CATEGORY_PROTECTOR, 0.95, "runtime type ZYXDNGuarder"),
    Marker(b"HVMRuntm.dll", "DNGuard", CATEGORY_PROTECTOR, 0.9, "runtime library HVMRuntm.dll"),
    Marker(b"costura.costura.dll.compressed", "Costura.Fody", B, 0.95, "embedded resource costura.costura.dll.compressed"),
    Marker(b"Eziriz's \".NET Reactor\"", ".NET Reactor", CATEGORY_PROTECTOR, 0.95, "user string naming .NET Reactor"),
)

# substrings of version information values (case-insensitive) or names of version information keys
VERSION_INFO_MARKERS: Tuple[Tuple[str, str, str, float], ...] = (
    ("Inno Setup", "Inno Setup", I, 0.85),
    ("Nullsoft Install System", "NSIS", I, 0.85),
    ("InstallShield", "InstallShield", I, 0.75),
    ("Wise Installation", "Wise Installer", I, 0.8),
    ("Setup Factory", "Setup Factory", I, 0.75),
    ("Advanced Installer", "Advanced Installer", I, 0.75),
    ("Smart Install Maker", "Smart Install Maker", I, 0.75),
    ("WinRAR self-extracting", "WinRAR SFX", I, 0.8),
    ("7z SFX", "7-Zip SFX", I, 0.75),
    ("Wextract", "IExpress", I, 0.7),
    ("SquirrelAwareVersion", "Squirrel installer", I, 0.9),
)

del B, I
