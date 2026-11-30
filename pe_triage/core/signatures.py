"""Packer, protector, compiler, installer and bundler detection.

:func:`detect_packer_compiler` combines these kinds of evidence:

* byte signatures (see :mod:`.sigdata`) at the entry point and, when the file
  content is given, at the code the entry point jumps to (up to four
  ``jmp``/``push; ret``/``jmp [mem]`` hops, after leading NOP padding);
* section names that packers, protectors and installers write, and sections
  with blank or unprintable names;
* imports (also delay-load imports), the CLR header and metadata of .NET
  assemblies (protector attributes, mixed-mode flags), resources (version
  information, script resources) and the overlay type;
* the linker version, the Rich header (the exact MSVC toolset of the linker)
  and, with the file content, the DOS header a linker writes (tcc, OPTLINK)
  and marker strings (Go build information with the Go version, rustc paths
  with the commit hash, GHC's runtime information with its version, Intel's
  compiler banner, installer and bundler cookies, UPX's pack header with its
  version);
* packer versions from their own markers (MPRESS's DOS header text, the
  PECompact build in the first section header) or, for tools that embed none
  (ASPack, Themida/WinLicense), the release range of the matched stub;
* optional user signatures (:mod:`.userdb`).

Evidence for the same name is merged; the confidence of a detection is
``1 - prod(1 - c)`` over its pieces of evidence, rounded to two decimals and
capped at 0.99.  Confidences are fixed weights for ranking, not calibrated
probabilities.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Mapping, Optional, Tuple

from .clr import clr_flag_names
from .entry import EntryChain, follow_entry, skip_nops
from .errors import ParseError
from .overlay import OverlayInfo, classify_overlay
from .patterns import BytePattern
from .pe_parser import PEInfo
from .reader import Buffer, ByteReader
from .resources import RT_VERSION, parse_version_info
from .rich_header import RichHeader, parse_rich_header
from .richdb import linker_version_of, msvc_release_for_build, product_name
from .sigdata import (
    BORLAND_CPP,
    CATEGORIES,
    CATEGORY_BUNDLER,
    CATEGORY_COMPILER,
    CATEGORY_INSTALLER,
    CATEGORY_PACKER,
    CATEGORY_PROTECTOR,
    CATEGORY_TOOL,
    CATEGORY_USER,
    CONTENT_MARKERS,
    DELPHI,
    DIGITAL_MARS,
    DOTNET,
    DOTNET_MARKERS,
    ENTRY_SIGNATURES,
    GCC_NAME,
    GHC,
    INTEL_CPP,
    MSVC,
    SECTION_SIGNATURES,
    TINY_C,
    VERSION_INFO_MARKERS,
    EntrySignature,
    Marker,
    SectionSignature,
)
from .userdb import MAX_SECTION_SCAN, UserDatabase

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
    "GCC_NAME",
    "Detection",
    "BytePattern",
    "ENTRY_SIGNATURES",
    "SECTION_SIGNATURES",
    "CONTENT_MARKERS",
    "DOTNET_MARKERS",
    "UpxInfo",
    "upx_info",
    "go_version",
    "mpress_version",
    "pecompact_build",
    "pecompact_version",
    "detect_packer_compiler",
    "visual_studio_for_linker",
]

MAX_CONFIDENCE = 0.99
#: Content bytes searched for marker strings (the start of a larger file).
MAX_MARKER_SCAN = 256 * 1024 * 1024
#: Bytes of the .NET #Strings and #US heaps searched for protector names.
MAX_HEAP_SCAN = 16 * 1024 * 1024
_THEMIDA_BLANK_SECTIONS = 2
_HEX = frozenset(b"0123456789abcdef")
_FPC_VERSION = re.compile(rb"FPC (\d{1,2}\.\d{1,2}\.\d{1,2}) \[\d{4}/\d\d/\d\d\]")
_ELECTRON_VERSION = re.compile(rb"Chrome/(\d{1,4}(?:\.\d{1,6}){1,3}) Electron/(\d{1,4}(?:\.\d{1,6}){1,3})")
_DOTNET_BUNDLE = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
_CX_FREEZE = (b"Unable to change DLL search path!", b"Out of memory creating sys.path!",
              b"Unable to calculate directory of executable!")
_OBFUSCAR_IL = BytePattern.parse("06 91 06 61 20 AA 00 00 00 61 D2 9C 06 17 58 0A")
_CRYPTO_OBFUSCATOR_IL = (BytePattern.parse("00 02 20 ?? ?? 00 0A 20 FF FF FF 00 28 ?? ?? ?? ?? 2A"),
                         BytePattern.parse("02 91 20 3F FF FF FF 5F 1F 18 62 0A 06 7E ?? ?? ?? ?? 02 17 58 91 1F 10 62 60 0A 06 7E"))
_EAZFUSCATOR_NAMES = BytePattern.parse("00" + " E2 80 ??" * 10)
_UPX_METHODS: Mapping[int, str] = MappingProxyType({
    2: "NRV2B", 3: "NRV2B", 4: "NRV2B", 5: "NRV2D", 6: "NRV2D", 7: "NRV2D", 8: "NRV2E", 9: "NRV2E", 10: "NRV2E",
    14: "LZMA", 15: "DEFLATE",
})
_UPX_FORMATS: Mapping[int, str] = MappingProxyType({9: "win32/pe", 36: "win64/pe", 21: "wince/arm"})
#: Texts MPRESS writes into the DOS header at offset 0x2E (13 bytes).
_MPRESS_STUB_TEXTS = frozenset({b"It's .NET EXE", b"Win32 .EXE.\r\n", b"Win64 .EXE.\r\n", b"Win32 .DLL.\r\n",
                                b"Win64 .DLL.\r\n"})
_MPRESS_STUB_OFFSET = 0x2E
#: MPRESS writes ``v<version>`` into the 16 bytes before offset 0x200.
_MPRESS_VERSION_AREA = (0x1F0, 0x200)
_MPRESS_VERSION = re.compile(rb"v(\d{1,2}\.\d{1,3}[0-9A-Za-z.]{0,8})")
#: PECompact 2.x/3.x write ``PEC2`` and the build number into the first section header
#: (the PointerToRelocations and PointerToLinenumbers fields).
_PECOMPACT_BUILDS: Mapping[int, str] = MappingProxyType({
    20206: "2.70", 20240: "2.78a", 20243: "2.79b1", 20245: "2.79bB", 20247: "2.79bD", 20250: "2.80", 20252: "2.80b1",
    20256: "2.80b5", 20261: "2.82", 20285: "2.92.0", 20288: "2.93b3", 20294: "2.96.2", 20295: "2.97b1",
    20296: "2.98", 20300: "2.98.04", 20301: "2.98.05", 20302: "2.98.06", 20303: "2.99b", 20308: "3.00.2",
    20312: "3.01.3", 20317: "3.02.1", 20318: "3.02.2", 20323: "3.03.5b", 20327: "3.03.9b", 20329: "3.03.10b",
    20334: "3.03.12b", 20342: "3.03.18b", 20343: "3.03.19b", 20344: "3.03.20b", 20345: "3.03.21b", 20348: "3.03.23b",
})
_PECOMPACT_LAST_2X = 20308
#: The DOS header and stub tcc writes (the PE header follows at 0x80).
_TCC_DOS_HEADER = (b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8" + b"\x00" * 7 + b"\x40"
                   + b"\x00" * 35 + b"\x80\x00\x00\x00"
                   + b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21"
                   + b"This program cannot be run in DOS mode.\r\r\n$"
                   + b"\x00" * 7 + b"PE\x00\x00")
#: The DOS stub text of OPTLINK, the linker of Digital Mars C/C++ (and of 32-bit DMD), at 0x40.
_OPTLINK_STUB = b"Requires Win32   $"
_OPTLINK_STUB_OFFSET = 0x40
_OPTLINK_E_LFANEW = 0x60
_DMC_RELEASES: Mapping[Tuple[int, int], str] = MappingProxyType({(7, 80): "8.38-8.45", (8, 0): "8.52-8.57"})
_D_NAME = "D (DMD/LDC)"
_GHC_VERSION = re.compile(rb"GHC version\x00{1,16}(\d{1,2}\.\d{1,2}(?:\.\d{1,4}){0,2})\x00")
_INTEL_BANNER = re.compile(rb"Intel\(R\) C\+\+ Compiler for ([ -~]{1,80}?), Version (\d{1,4}(?:\.\d{1,4}){0,3})")
_THEMIDA = "Themida/WinLicense"
_GCC_RUNTIMES = frozenset({
    "libgcc_s_dw2-1.dll", "libgcc_s_seh-1.dll", "libgcc_s_sjlj-1.dll", "libstdc++-6.dll", "libwinpthread-1.dll",
})
_LLVM_RUNTIMES = frozenset({"libc++.dll", "libunwind.dll"})
_BORLAND_MEMORY_MANAGER = "borlndmm.dll"
_RUST_STD = re.compile(r"^std-[0-9a-f]{8,16}\.dll$")
_MSVC_RUNTIME_LOOKUP: Mapping[str, str] = MappingProxyType({
    "msvcr70": "Visual Studio .NET 2002", "msvcp70": "Visual Studio .NET 2002",
    "msvcr71": "Visual Studio .NET 2003", "msvcp71": "Visual Studio .NET 2003",
    "msvcr80": "Visual Studio 2005", "msvcp80": "Visual Studio 2005",
    "msvcr90": "Visual Studio 2008", "msvcp90": "Visual Studio 2008",
    "msvcr100": "Visual Studio 2010", "msvcp100": "Visual Studio 2010",
    "msvcr110": "Visual Studio 2012", "msvcp110": "Visual Studio 2012",
    "msvcr120": "Visual Studio 2013", "msvcp120": "Visual Studio 2013",
    "vcruntime140": "Visual Studio 2015 or later", "vcruntime140_1": "Visual Studio 2019 or later",
    "msvcp140": "Visual Studio 2015 or later",
})
_OVERLAY_DETECTIONS: Mapping[str, Tuple[str, str, float]] = MappingProxyType({
    "nsis": ("NSIS", CATEGORY_INSTALLER, 0.9),
    "inno": ("Inno Setup", CATEGORY_INSTALLER, 0.8),
    "7z-sfx": ("7-Zip SFX", CATEGORY_INSTALLER, 0.9),
    "7z": ("7-Zip SFX", CATEGORY_INSTALLER, 0.6),
    "rar": ("WinRAR SFX", CATEGORY_INSTALLER, 0.7),
    "rar-sfx": ("WinRAR SFX", CATEGORY_INSTALLER, 0.85),
    "zip": ("ZIP self-extractor", CATEGORY_INSTALLER, 0.5),
    "cab": ("CAB self-extractor", CATEGORY_INSTALLER, 0.6),
    "installshield": ("InstallShield", CATEGORY_INSTALLER, 0.8),
    "wise": ("Wise Installer", CATEGORY_INSTALLER, 0.85),
    "pyinstaller": ("PyInstaller", CATEGORY_BUNDLER, 0.9),
})


@dataclass(frozen=True)
class Detection:
    """One identified packer, protector, compiler, installer, bundler or user signature."""

    name: str
    confidence: float
    evidence: Tuple[str, ...]
    category: str = CATEGORY_PACKER


def visual_studio_for_linker(major: int, minor: int) -> Optional[str]:
    """Visual Studio release whose link.exe writes linker version ``major.minor`` (None if unknown)."""
    if major == 14:
        if minor < 10:
            return "Visual Studio 2015"
        if minor < 20:
            return "Visual Studio 2017"
        if minor < 30:
            return "Visual Studio 2019"
        if minor < 50:
            return "Visual Studio 2022"
        return "a Visual Studio release newer than 2022"
    return {
        (5, 0): "Visual C++ 5.0", (5, 10): "Visual C++ 5.0", (6, 0): "Visual C++ 6.0",
        (7, 0): "Visual Studio .NET 2002", (7, 10): "Visual Studio .NET 2003", (8, 0): "Visual Studio 2005",
        (9, 0): "Visual Studio 2008", (10, 0): "Visual Studio 2010", (11, 0): "Visual Studio 2012",
        (12, 0): "Visual Studio 2013",
    }.get((major, minor))


class _Collector:
    """Merges evidence per detection name, keeping first-seen order."""

    def __init__(self) -> None:
        self._order: List[str] = []
        self._category: Dict[str, str] = {}
        self._evidence: Dict[str, List[Tuple[str, float]]] = {}
        self._versions: Dict[str, str] = {}

    def add(self, name: str, category: str, confidence: float, evidence: str, version: str = "") -> None:
        if name not in self._evidence:
            self._order.append(name)
            self._category[name] = category
            self._evidence[name] = []
        if all(text != evidence for text, _ in self._evidence[name]):
            self._evidence[name].append((evidence, confidence))
        if version and name not in self._versions:
            self._versions[name] = version

    def has(self, name: str) -> bool:
        return name in self._evidence

    def version_of(self, name: str) -> str:
        """The first version some evidence for ``name`` named ("" when none did)."""
        return self._versions.get(name, "")

    def result(self) -> List[Detection]:
        detections = []
        for name in self._order:
            remaining = 1.0
            for _, confidence in self._evidence[name]:
                remaining *= 1.0 - confidence
            combined = min(MAX_CONFIDENCE, round(1.0 - remaining, 2))
            detections.append(Detection(
                name, combined, tuple(text for text, _ in self._evidence[name]), self._category[name]
            ))
        detections.sort(key=lambda item: (-item.confidence, item.name))
        return detections


def _printable(name: bytes) -> bool:
    return all(0x20 <= value < 0x7F for value in name)


def _machine(pe: PEInfo) -> str:
    return "x64" if pe.file_header.machine == 0x8664 else ("x86" if pe.file_header.machine == 0x14C else "other")


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def _matching(pe: PEInfo, code: bytes, offset: int) -> List[EntrySignature]:
    machine = _machine(pe)
    best: Dict[str, EntrySignature] = {}
    for signature in ENTRY_SIGNATURES:
        if signature.machine is not None and signature.machine != machine:
            continue
        if signature.pattern.matches(code, offset):
            current = best.get(signature.name)
            if current is None or len(signature.pattern) > len(current.pattern):
                best[signature.name] = signature  # one stub per name: the most specific pattern
    return list(best.values())


def _check_entry(pe: PEInfo, chain: Optional[EntryChain], found: _Collector) -> None:
    codes = chain.code if chain is not None and chain.code else (pe.entry_bytes,)
    for hop, code in enumerate(codes):
        nops = 0
        matches = _matching(pe, code, 0)
        if not matches:
            nops = skip_nops(code)
            matches = _matching(pe, code, nops) if nops else []
        if not matches:
            continue
        where = "entry point"
        if hop and chain is not None:
            where = "code reached from the entry point through " + " -> ".join(item.kind for item in chain.hops[:hop])
        padding = f" after {nops} NOP byte(s)" if nops else ""
        for signature in matches:
            version = f" (stub of version {signature.version})" if signature.version else ""
            found.add(signature.name, signature.category, signature.confidence,
                      f"{where} matches the {signature.description}{padding}{version}", signature.version)
        return  # the first place with a known stub wins


def _check_entry_special(pe: PEInfo, chain: Optional[EntryChain], reader: Optional[ByteReader],
                         found: _Collector) -> None:
    code = pe.entry_bytes
    if len(code) >= 10 and code[0] == 0x68 and code[5] == 0xE8 and reader is not None and not pe.is_pe32_plus:
        header = pe.rva_to_offset(struct.unpack_from("<I", code, 1)[0] - pe.image_base)
        if header is not None and reader.read_upto(header, 4) == b"VB5!":
            version = "5" if pe.imports_from("msvbvm50.dll") else "6"
            found.add(f"Visual Basic {version}", CATEGORY_COMPILER, 0.95,
                      "entry point pushes the VB5! project header and calls ThunRTMain")
    for text in (chain.code if chain is not None else (code,)):
        if len(text) >= 24 and text[0] in (0xEB, 0xE8) and b"\x8b\x54\x24\x0c" in text[:48] \
                and b"\x83\x82\xb8\x00\x00\x00" in text[:56]:
            found.add("Obsidium", CATEGORY_PROTECTOR, 0.8,
                      "entry point stub adjusts the exception context EIP (mov edx, [esp+0Ch]; add [edx+0B8h])")
            break


# ---------------------------------------------------------------------------
# sections, imports, linker
# ---------------------------------------------------------------------------

_SECTION_LOOKUP: Mapping[str, SectionSignature] = MappingProxyType({
    alias.lower(): signature for signature in SECTION_SIGNATURES for alias in signature.section_names
})


def _check_sections(pe: PEInfo, found: _Collector) -> None:
    blank = 0
    for section in pe.sections:
        signature = _SECTION_LOOKUP.get(section.short_name.lower())
        if signature is not None:
            found.add(signature.name, signature.category, signature.confidence,
                      f"section named {section.short_name}")
        stored = section.raw_name.rstrip(b"\x00")
        if not stored.strip(b" ") or not _printable(stored):
            blank += 1
    names = {section.short_name for section in pe.sections}
    if ".itext" in names:
        found.add(DELPHI, CATEGORY_COMPILER, 0.5, "section named .itext (Embarcadero linker, Delphi 2009 or later)")
    if {"CODE", "DATA"} <= names:
        found.add(DELPHI, CATEGORY_COMPILER, 0.5, "sections named CODE and DATA (Borland linker)")
    if blank >= _THEMIDA_BLANK_SECTIONS:
        found.add("Themida/WinLicense", CATEGORY_PROTECTOR, 0.4,
                  f"{blank} sections with blank or unprintable names (as Themida/WinLicense writes them)")


def _library(name: str) -> str:
    lower = name.lower()
    return lower[:-4] if lower.endswith(".dll") else lower


def _check_imports(pe: PEInfo, found: _Collector) -> None:
    for dll in pe.all_imports:
        lower = dll.name.lower()
        names = [function.name or "" for function in dll.functions]
        if lower == "mscoree.dll":
            # only evidence when a valid CLR header backs it: a native image can import the .NET start-up
            # stub to pass for an assembly (the anomaly mscoree_import_without_clr reports that case)
            for entry in ("_CorExeMain", "_CorDllMain"):
                if entry in names and pe.is_dotnet:
                    found.add(DOTNET, CATEGORY_COMPILER, 0.9, f"imports mscoree.dll!{entry}")
        elif lower in ("msvbvm60.dll", "msvbvm50.dll"):
            version = "6" if lower == "msvbvm60.dll" else "5"
            found.add(f"Visual Basic {version}", CATEGORY_COMPILER, 0.9, f"imports {dll.name}")
        elif lower.endswith(".bpl"):
            found.add(DELPHI, CATEGORY_COMPILER, 0.7, f"imports the Borland package {dll.name}")
        elif lower == _BORLAND_MEMORY_MANAGER:
            found.add(DELPHI, CATEGORY_COMPILER, 0.6, f"imports {dll.name} (Borland memory manager)")
        elif lower in _GCC_RUNTIMES:
            found.add(GCC_NAME, CATEGORY_COMPILER, 0.7, f"imports {dll.name} (GCC runtime)")
        elif lower in _LLVM_RUNTIMES:
            found.add("Clang/LLVM", CATEGORY_COMPILER, 0.7, f"imports {dll.name} (LLVM runtime)")
        elif _RUST_STD.match(lower):
            found.add("Rust", CATEGORY_COMPILER, 0.8, f"imports {dll.name} (Rust standard library)")
        elif _library(lower) in _MSVC_RUNTIME_LOOKUP:
            found.add(MSVC, CATEGORY_COMPILER, 0.6, f"imports {dll.name} ({_MSVC_RUNTIME_LOOKUP[_library(lower)]} runtime)")
        if any("sysinit@@" in name.lower() for name in names):
            found.add(DELPHI, CATEGORY_COMPILER, 0.8, f"imports SysInit symbols from {dll.name}")


def _rich_linker(rich: RichHeader) -> Optional[Tuple[int, int, str]]:
    """``(tool id, build, release text)`` of the Rich header's linker entry (the one with most objects)."""
    linkers = [entry for entry in rich.entries if linker_version_of(entry.tool_id, entry.version) is not None]
    if not linkers:
        return None
    entry = max(linkers, key=lambda item: (item.count, item.version))
    return entry.tool_id, entry.version, msvc_release_for_build(entry.tool_id, entry.version)


def _check_linker(pe: PEInfo, rich: Optional[RichHeader], rich_known: bool, found: _Collector) -> None:
    header = pe.optional_header
    major, minor = header.major_linker_version, header.minor_linker_version
    version = header.linker_version
    if rich is not None:
        found.add(MSVC, CATEGORY_COMPILER, 0.7, "Rich header present (written by Microsoft link.exe)")
        linker = _rich_linker(rich)
        if linker is not None:
            tool, build, release = linker
            found.add(MSVC, CATEGORY_COMPILER, 0.2,
                      f"Rich header: {product_name(tool)} build {build}" + (f", {release}" if release else ""))
    if pe.is_dotnet:
        return  # managed compilers write their own linker versions
    studio = visual_studio_for_linker(major, minor)
    if rich is not None and studio is not None:
        found.add(MSVC, CATEGORY_COMPILER, 0.2, f"linker version {version} ({studio})")
    if rich_known and rich is None and (major, minor) == (14, 0):
        found.add("Clang/LLVM", CATEGORY_COMPILER, 0.5,
                  "linker version 14.0 without a Rich header (as lld-link writes it)")
    if (major, minor) == (3, 0) and found.has("Go"):
        found.add("Go", CATEGORY_COMPILER, 0.4, "linker version 3.0 (Go linker)")
    if major == 2:
        if found.has(DELPHI) or found.has(BORLAND_CPP):
            if minor == 25:
                found.add(DELPHI if found.has(DELPHI) else BORLAND_CPP, CATEGORY_COMPILER, 0.3,
                          "linker version 2.25 (Borland linker)")
        else:
            found.add(GCC_NAME, CATEGORY_COMPILER, 0.4, f"linker version {version} (GNU ld)")
    if pe.timestamp == 0x2A425E19 and found.has(DELPHI):
        found.add(DELPHI, CATEGORY_COMPILER, 0.5, "timestamp 0x2A425E19 (1992-06-19 22:22:17 UTC, written by older Borland linkers)")


# ---------------------------------------------------------------------------
# content: markers, versions, UPX
# ---------------------------------------------------------------------------

def _header_limit(pe: PEInfo, size: int) -> int:
    first_raw = min((s.pointer_to_raw_data for s in pe.sections if s.size_of_raw_data), default=0)
    return min(size, max(pe.optional_header.size_of_headers, first_raw), 0x10000)


def _rustc_commit(data: bytes) -> Optional[str]:
    """The commit hash in ``/rustc/<40 hex digits>/`` (or the backslash form) from panic locations."""
    for needle, separator in ((b"/rustc/", 0x2F), (b"\\rustc\\", 0x5C)):
        position = data.find(needle)
        tries = 0
        while position >= 0 and tries < 64:
            tries += 1
            digits = data[position + len(needle):position + len(needle) + 41]
            if len(digits) == 41 and digits[40] == separator and all(value in _HEX for value in digits[:40]):
                return digits[:40].decode("ascii")
            position = data.find(needle, position + 1)
    return None


def _uvarint(data: bytes, position: int) -> Tuple[int, int]:
    value, shift = 0, 0
    while position < len(data) and shift < 35:
        byte = data[position]
        value |= (byte & 0x7F) << shift
        position += 1
        if not byte & 0x80:
            return value, position
        shift += 7
    return -1, position


def go_version(pe: PEInfo, data: bytes) -> str:
    """The Go version (``go1.21.5``) from the build-information header ("" when absent or unreadable)."""
    position = data.find(b"\xff Go buildinf:")
    if position < 0 or position + 32 > len(data):
        return ""
    pointer_size, flags = data[position + 14], data[position + 15]
    if flags & 2:  # Go 1.18 and later: inline varint-prefixed strings
        length, start = _uvarint(data, position + 32)
        if not 0 < length <= 64:
            return ""
        text = data[start:start + length]
    elif pointer_size in (4, 8):  # older: pointer to a string header {data, len}
        fmt = (">" if flags & 1 else "<") + ("Q" if pointer_size == 8 else "I")
        reader = ByteReader(data)
        offset = pe.rva_to_offset(struct.unpack_from(fmt, data, position + 16)[0] - pe.image_base)
        if offset is None or not reader.contains(offset, 2 * pointer_size):
            return ""
        string_va, length = struct.unpack_from(fmt[0] + fmt[1] * 2, data, offset)
        target = pe.rva_to_offset(string_va - pe.image_base)
        if target is None or not 0 < length <= 64 or not reader.contains(target, length):
            return ""
        text = data[target:target + length]
    else:
        return ""
    try:
        decoded = text.decode("ascii")
    except UnicodeDecodeError:
        return ""
    return decoded if decoded.startswith("go") and decoded.isprintable() else ""


@dataclass(frozen=True)
class UpxInfo:
    """UPX evidence: the stub, the section names and the ``UPX!`` pack header (version, method, format)."""

    stub: bool = False
    sections: bool = False
    header: bool = False
    header_valid: bool = False
    version: str = ""
    method: str = ""
    format: str = ""

    @property
    def modified(self) -> str:
        """Why the file looks like a modified UPX image ("" when it does not)."""
        if (self.stub or self.sections) and not self.header:
            return "the UPX stub or section names are present but the UPX! pack header is missing"
        if (self.stub or self.sections) and not self.header_valid:
            return "the UPX! pack header fails its checksum"
        if self.stub and self.header and not self.sections:
            return "the UPX stub and pack header are present but the UPX0/UPX1 sections were renamed"
        return ""


def upx_info(pe: PEInfo, data: Optional[Buffer]) -> UpxInfo:
    """UPX evidence for ``pe``; the pack header is searched in the headers of ``data``."""
    names = {section.short_name.upper() for section in pe.sections}
    sections = bool(names & {"UPX0", "UPX1", ".UPX0", ".UPX1"})
    code = pe.entry_bytes
    stub = any(signature.name == "UPX" and signature.pattern.matches(code) for signature in ENTRY_SIGNATURES)
    if data is None:
        return UpxInfo(stub, sections)
    view = ByteReader(data).view
    head = bytes(view[:_header_limit(pe, len(view))])
    position = head.find(b"UPX!", 0x40)
    if position < 0:
        return UpxInfo(stub, sections)
    record = head[position:position + 32]
    valid = len(record) == 32 and record[4] >= 10 and sum(record[4:31]) % 251 == record[31]
    version = ""
    before = head[max(0, position - 6):position]
    match = re.search(rb"(\d\.\d{2})\x00?$", before)
    if match:
        version = match.group(1).decode("ascii")
    else:
        stamp = re.search(rb"\$Id: UPX (\d\.\d{2})", bytes(view[:1024]))
        version = stamp.group(1).decode("ascii") if stamp else ""
    method = _UPX_METHODS.get(record[6], f"method {record[6]}") if len(record) > 6 else ""
    file_format = _UPX_FORMATS.get(record[5], f"format {record[5]}") if len(record) > 5 else ""
    return UpxInfo(stub, sections, True, valid, version, method, file_format)


def _check_upx(pe: PEInfo, data: Optional[bytes], found: _Collector) -> None:
    info = upx_info(pe, data)
    if info.header and info.header_valid:
        details = ", ".join(part for part in (f"version {info.version}" if info.version else "", info.format,
                                              info.method) if part)
        found.add("UPX", CATEGORY_PACKER, 0.3, f"valid UPX! pack header ({details})" if details else "valid UPX! pack header")
    if info.modified and data is not None:
        found.add("UPX (modified)", CATEGORY_PACKER, 0.7, info.modified)


def mpress_version(data: Buffer) -> Optional[str]:
    """MPRESS's version from the DOS header ("2.19"); "" when only the MPRESS text is there, None without it."""
    view = ByteReader(data).view
    text = bytes(view[_MPRESS_STUB_OFFSET:_MPRESS_STUB_OFFSET + 13])
    if text not in _MPRESS_STUB_TEXTS:
        return None
    low, high = _MPRESS_VERSION_AREA
    match = _MPRESS_VERSION.search(bytes(view[low:high]))
    return match.group(1).decode("ascii") if match else ""


def pecompact_build(pe: PEInfo, data: Buffer) -> Optional[int]:
    """The build number PECompact 2.x/3.x store after ``PEC2`` in the first section header (None without it)."""
    if not pe.sections:
        return None
    reader = ByteReader(data)
    table = pe.e_lfanew + 24 + pe.file_header.size_of_optional_header
    if not reader.contains(table + 24, 8) or reader.bytes_at(table + 24, 4) != b"PEC2":
        return None
    return reader.u32(table + 28)


def pecompact_version(build: int) -> str:
    """The PECompact release of build number ``build`` (a range or ``2.x (build N)`` when unknown)."""
    if build in _PECOMPACT_BUILDS:
        return _PECOMPACT_BUILDS[build]
    if build == 0:
        return "2.20-2.68"
    return f"{'3' if build > _PECOMPACT_LAST_2X else '2'}.x (build {build})"


def _check_versions(pe: PEInfo, data: Optional[bytes], found: _Collector) -> None:
    """Versions of packers and protectors from their own markers (or, without one, from their section names)."""
    names = {section.short_name for section in pe.sections}
    if data is not None:
        version = mpress_version(data)
        if version is not None:
            found.add("MPRESS", CATEGORY_PACKER, 0.6,
                      "MPRESS text in the DOS header" + (f" with the version string v{version}" if version else ""),
                      version)
        build = pecompact_build(pe, data)
        if build is not None:
            release = pecompact_version(build)
            found.add("PECompact", CATEGORY_PACKER, 0.6,
                      f"first section header holds PECompact's PEC2 marker with build {build} (version {release})",
                      release)
    if {".aspack", ".adata"} <= names and found.has("ASPack") and not found.version_of("ASPack"):
        found.add("ASPack", CATEGORY_PACKER, 0.2, "sections named .aspack and .adata (written by ASPack 2.12 or later)",
                  "2.12 or later")
    third = sorted(names & {".themida", ".winlice"})
    if third and not found.version_of(_THEMIDA):
        found.add(_THEMIDA, CATEGORY_PROTECTOR, 0.0,
                  f"section named {third[0]} without an older entry stub (Themida/WinLicense 3.x)", "3.x")


def _check_toolchain_headers(pe: PEInfo, data: bytes, rich: Optional[RichHeader], found: _Collector) -> None:
    """Compilers recognised by their linker's DOS header: Tiny C (tcc) and Digital Mars (OPTLINK)."""
    if pe.is_dotnet:
        return
    header = pe.optional_header
    linker = (header.major_linker_version, header.minor_linker_version)
    if rich is None and linker == (6, 0) and data[:len(_TCC_DOS_HEADER)] == _TCC_DOS_HEADER:
        found.add(TINY_C, CATEGORY_COMPILER, 0.6,
                  "tcc's DOS header and stub, linker version 6.0 and no Rich header (written by the tcc linker)")
    stub = data[_OPTLINK_STUB_OFFSET:_OPTLINK_STUB_OFFSET + len(_OPTLINK_STUB)]
    if pe.e_lfanew == _OPTLINK_E_LFANEW and stub == _OPTLINK_STUB:
        if found.has(_D_NAME):
            found.add(_D_NAME, CATEGORY_COMPILER, 0.3, "DOS stub 'Requires Win32' (linked with OPTLINK)")
            return
        found.add(DIGITAL_MARS, CATEGORY_COMPILER, 0.5,
                  "DOS stub 'Requires Win32' written by OPTLINK, the Digital Mars linker")
        if any(section.short_name == ".CRT$XIA" for section in pe.sections):
            found.add(DIGITAL_MARS, CATEGORY_COMPILER, 0.3,
                      "section named .CRT$XIA (Digital Mars C run-time initialisers)")
    if found.has(DIGITAL_MARS) and linker in _DMC_RELEASES:
        found.add(DIGITAL_MARS, CATEGORY_COMPILER, 0.1,
                  f"linker version {header.linker_version} (Digital Mars {_DMC_RELEASES[linker]})")


def _scan(data: bytes) -> bytes:
    return data[:MAX_MARKER_SCAN] if len(data) > MAX_MARKER_SCAN else data


def _check_markers(pe: PEInfo, data: bytes, overlay: OverlayInfo, found: _Collector) -> None:
    scan = _scan(data)
    header_limit = _header_limit(pe, len(scan))
    overlay_start = pe.overlay_offset if pe.overlay_offset is not None else len(scan)
    for marker in CONTENT_MARKERS:
        low, high = {"headers": (0, header_limit), "overlay": (overlay_start, len(scan))}.get(marker.scope, (0, len(scan)))
        position = scan.find(marker.needle, low, high)
        if position < 0:
            continue
        text = marker.description
        version_text = ""
        if marker.name == "Inno Setup" and marker.needle.startswith(b"Inno"):
            version = scan[position + len(marker.needle):position + len(marker.needle) + 16].split(b")", 1)[0]
            if version and all(0x20 <= value < 0x7F for value in version):
                version_text = version.decode("ascii")
                text += f" (version {version_text})"
        elif marker.name == INTEL_CPP and marker.needle.startswith(b"Intel(R) C++"):
            banner = _INTEL_BANNER.match(scan, position, min(len(scan), position + 160))
            if banner:
                version_text = banner.group(2).decode("ascii")
                text += f" (for {banner.group(1).decode('ascii')}, version {version_text})"
        found.add(marker.name, marker.category, marker.confidence, text, version_text)
    if found.has(GHC):
        ghc = _GHC_VERSION.search(scan)
        if ghc:
            version = ghc.group(1).decode("ascii")
            found.add(GHC, CATEGORY_COMPILER, 0.1, f"GHC version {version} (from the runtime information)", version)
    commit = _rustc_commit(scan)
    if commit is not None:
        found.add("Rust", CATEGORY_COMPILER, 0.8, f"rustc source path in the file (rustc commit {commit})")
    version = go_version(pe, scan)
    if version:
        found.add("Go", CATEGORY_COMPILER, 0.1, f"Go version {version} (from the build information)")
    match = _FPC_VERSION.search(scan)
    if match:
        found.add("Free Pascal", CATEGORY_COMPILER, 0.85, f"Free Pascal version string FPC {match.group(1).decode()}")
    match = _ELECTRON_VERSION.search(scan)
    if match:
        found.add("Electron", CATEGORY_BUNDLER, 0.9,
                  f"build string Electron {match.group(2).decode()} (Chrome {match.group(1).decode()})")
    if all(needle in scan for needle in _CX_FREEZE):
        found.add("cx_Freeze", CATEGORY_BUNDLER, 0.85, "cx_Freeze start-up error messages")
    position = scan.find(_DOTNET_BUNDLE)
    if position >= 8:
        if struct.unpack_from("<Q", scan, position - 8)[0]:
            found.add(".NET single-file bundle", CATEGORY_BUNDLER, 0.9, "apphost bundle signature with a bundle header offset")
        else:
            found.add(".NET application host", CATEGORY_BUNDLER, 0.6, "apphost bundle signature without a bundle (launcher only)")
    kind = _OVERLAY_DETECTIONS.get(overlay.kind)
    if kind is not None:
        name, category, confidence = kind
        if overlay.kind == "cab" and found.has("WiX Burn bootstrapper"):
            name, category, confidence = "WiX Burn bootstrapper", CATEGORY_INSTALLER, 0.6
        text = f"the overlay is {overlay.description}"
        if overlay.pyinstaller is not None and overlay.pyinstaller.python_version:
            text += f" (Python {overlay.pyinstaller.python_version})"
        if overlay.version:
            text += f" (version {overlay.version})"
        found.add(name, category, confidence, text)
    elif overlay.pyinstaller is not None:
        found.add("PyInstaller", CATEGORY_BUNDLER, 0.9, "PyInstaller archive cookie at the end of the file"
                  + (f" (Python {overlay.pyinstaller.python_version})" if overlay.pyinstaller.python_version else ""))


# ---------------------------------------------------------------------------
# .NET metadata and resources
# ---------------------------------------------------------------------------

def _heap(pe: PEInfo, view: memoryview, name: str) -> bytes:
    location = pe.clr.stream(name) if pe.clr is not None else None
    if location is None:
        return b""
    offset, size = location
    return bytes(view[offset:offset + min(size, MAX_HEAP_SCAN)])


def _check_dotnet(pe: PEInfo, data: Optional[bytes], found: _Collector) -> None:
    clr = pe.clr
    if clr is None or not clr.valid:
        return
    flags = ", ".join(clr_flag_names(clr.flags)) or "none"
    found.add(DOTNET, CATEGORY_COMPILER, 0.9,
              f"valid CLR header (runtime {clr.runtime_version}, metadata {clr.metadata_version or '?'}, flags {flags})")
    if not clr.il_only:
        found.add(".NET mixed-mode assembly", CATEGORY_COMPILER, 0.6,
                  "ILONLY flag clear: the assembly contains native code (C++/CLI or precompiled)"
                  + ("; NATIVE_ENTRYPOINT set" if clr.native_entry_point else ""))
    if data is None:
        return
    view = ByteReader(data).view
    strings = _heap(pe, view, "#Strings")
    users = _heap(pe, view, "#US")
    for marker in DOTNET_MARKERS:
        wide = marker.needle.decode("latin-1").encode("utf-16-le")
        if marker.needle in strings:
            found.add(marker.name, marker.category, marker.confidence, f"metadata names {marker.description}")
        elif wide in users:
            found.add(marker.name, marker.category, marker.confidence, f"user strings contain {marker.description}")
    if b"Costura\x00" in strings and b"AssemblyLoader\x00" in strings:
        found.add("Costura.Fody", CATEGORY_BUNDLER, 0.8, "metadata defines Costura.AssemblyLoader")
    scan = _scan(data)
    position = scan.find(b"ConfuserEx v")
    if position >= 0:
        raw = scan[position + 12:position + 32]
        version = re.match(rb"[0-9][0-9.]*[0-9]", raw)
        found.add("ConfuserEx", CATEGORY_PROTECTOR, 0.9,
                  "ConfuserEx version string" + (f" v{version.group(0).decode()}" if version else ""))
    first = pe.sections[0] if pe.sections else None
    code = b""
    if first is not None:
        start, end = pe.section_raw_range(first)
        code = scan[start:min(end, start + MAX_SECTION_SCAN * 16)]
    if b"InitializeArray\x00" in strings and b"GetString\x00" in strings and _OBFUSCAR_IL.search(code) >= 0:
        found.add("Obfuscar", CATEGORY_PROTECTOR, 0.8, "Obfuscar string-hiding IL routine")
    if b"AssemblyInfoAttribute\x00" in strings and any(pattern.search(code) >= 0 for pattern in _CRYPTO_OBFUSCATOR_IL):
        found.add("Crypto Obfuscator", CATEGORY_PROTECTOR, 0.8, "AssemblyInfoAttribute with Crypto Obfuscator IL")
    if b"fefef" in code[:1024] and _EAZFUSCATOR_NAMES.search(strings) >= 0:
        found.add("Eazfuscator.NET", CATEGORY_PROTECTOR, 0.7, "zero-width-character names in the metadata")


def _check_resources(pe: PEInfo, data: Optional[bytes], found: _Collector) -> None:
    tree = pe.resources
    if tree is None:
        return
    view = ByteReader(data).view if data is not None else None
    for entry in tree.entries:
        kind = entry.type.upper() if isinstance(entry.type, str) else entry.type
        name = entry.name.upper() if isinstance(entry.name, str) else entry.name
        if kind == "PYTHONSCRIPT":
            found.add("py2exe", CATEGORY_BUNDLER, 0.9, "resource type PYTHONSCRIPT")
        if name == ">AUTOHOTKEY SCRIPT<":
            found.add("AutoHotkey", CATEGORY_BUNDLER, 0.95, "resource named >AUTOHOTKEY SCRIPT<")
        if name == "CABINET" and kind == 10:
            found.add("IExpress", CATEGORY_INSTALLER, 0.85, "RCDATA resource named CABINET (IExpress package)")
        if view is not None and entry.offset is not None and kind == "PYTHONSCRIPT" \
                and bytes(view[entry.offset:entry.offset + 4]) == b"\x12\x34\x56\x78":
            found.add("py2exe", CATEGORY_BUNDLER, 0.6, "PYTHONSCRIPT resource starts with py2exe's magic 0x12345678")
    if view is None:
        return
    versions = [entry for entry in tree.of_type(RT_VERSION) if entry.offset is not None]
    if not versions:
        return
    entry = versions[0]
    info = parse_version_info(bytes(view[entry.offset:entry.offset + min(entry.size, 0x10000)]))  # type: ignore[index]
    for needle, name, category, confidence in VERSION_INFO_MARKERS:
        wanted = needle.lower()
        for key, value in info.strings:
            if wanted in value.lower() or wanted == key.lower():
                found.add(name, category, confidence, f"version information {key} = {value[:80]!r}")
                break


def _check_user(pe: PEInfo, data: Optional[bytes], chain: Optional[EntryChain], database: UserDatabase,
                found: _Collector) -> None:
    codes = chain.code if chain is not None and chain.code else (pe.entry_bytes,)
    section = pe.entry_section
    region = b""
    if data is not None and section is not None:
        start, end = pe.section_raw_range(section)
        region = data[start:min(end, start + MAX_SECTION_SCAN)]
    names = {item.short_name.lower() for item in pe.sections}
    source = database.source or "the user signature file"
    for signature in database.signatures:
        evidence = ""
        if signature.pattern is not None:
            if signature.ep_only:
                if any(signature.pattern.matches(code) for code in codes):
                    evidence = "entry point matches"
            elif region and signature.pattern.search(region, limit=256) >= 0:
                evidence = f"section {section.name} contains"  # type: ignore[union-attr]
        if not evidence and signature.section and signature.section.lower() in names:
            evidence = f"section named {signature.section} matches"
        if not evidence and signature.content and data is not None and signature.content in _scan(data):
            evidence = "file contains"
        if evidence:
            found.add(signature.name, signature.category, signature.confidence,
                      f"{evidence} a user signature from {source}")


def detect_packer_compiler(pe: PEInfo, data: Optional[Buffer] = None, *,
                           user_signatures: Optional[UserDatabase] = None,
                           chain: Optional[EntryChain] = None,
                           overlay: Optional[OverlayInfo] = None) -> List[Detection]:
    """Detections for ``pe``, strongest first.

    Without ``data`` only header-level evidence is used (entry-point bytes,
    section names, imports, linker version, CLR header flags).  With the file
    content the jump chain from the entry point, the Rich header, resources,
    .NET metadata, the overlay and the content markers are checked as well.
    ``chain`` and ``overlay`` may be passed when the caller already has them.
    """
    found = _Collector()
    content: Optional[bytes] = None
    reader: Optional[ByteReader] = None
    if data is not None:
        content = data if isinstance(data, bytes) else bytes(ByteReader(data).view)
        reader = ByteReader(content)
        if chain is None:
            chain = follow_entry(pe, content)
    _check_entry(pe, chain, found)
    _check_entry_special(pe, chain, reader, found)
    _check_sections(pe, found)
    _check_imports(pe, found)
    _check_dotnet(pe, content, found)
    _check_resources(pe, content, found)
    _check_upx(pe, content, found)
    _check_versions(pe, content, found)
    rich: Optional[RichHeader] = None
    if content is not None:
        try:
            rich = parse_rich_header(content)
        except ParseError:
            rich = None
        if overlay is None:
            overlay = classify_overlay(content, pe.overlay_offset) if pe.overlay_offset is not None else OverlayInfo()
        _check_markers(pe, content, overlay, found)
        _check_toolchain_headers(pe, content, rich, found)
    if user_signatures is not None:
        _check_user(pe, content, chain, user_signatures, found)
    _check_linker(pe, rich, content is not None, found)
    return found.result()
