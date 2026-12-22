"""Toolchain, installer and bundler identification (and user signatures).

:func:`detect_packer_compiler` combines these kinds of evidence:

* section names that a few tools write (UPX, NSIS, WiX Burn, the D runtime);
* imports (also delay-load imports) of documented run-time libraries, the
  CLR header and metadata of .NET assemblies (two open-source protector and
  bundler names, mixed-mode flags), resources (version information, script
  resources) and the overlay type;
* the linker version and the presence of a Rich header (written only by
  Microsoft's linker);
* with the file content, marker strings that run-times, installers and
  bundlers write (Go build information with the Go version, rustc paths with
  the commit hash, GHC's runtime information with its version, installer and
  bundler cookies);
* optional user signatures (:mod:`.userdb`), compared at the entry point and
  at the code the entry point jumps to.

Every built-in identifier is a single name or string with a public primary
source (see :mod:`.sigdata` and ``PROVENANCE.md``); byte signatures of packer
and protector stubs are not built in.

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
from typing import Callable, Dict, List, Mapping, Optional, Tuple

from .clr import clr_flag_names
from .entry import EntryChain, follow_entry
from .errors import ParseError
from .overlay import OverlayInfo, classify_overlay
from .pe_parser import PEInfo
from .reader import Buffer, ByteReader
from .resources import RT_VERSION, parse_version_info
from .rich_header import RichHeader, parse_rich_header
from .sigdata import (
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
    DOTNET,
    DOTNET_MARKERS,
    GCC_NAME,
    GHC,
    MSVC,
    SECTION_SIGNATURES,
    VERSION_INFO_MARKERS,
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
    "SECTION_SIGNATURES",
    "CONTENT_MARKERS",
    "DOTNET_MARKERS",
    "go_version",
    "detect_packer_compiler",
    "visual_studio_for_linker",
]

MAX_CONFIDENCE = 0.99
#: Evidence strings kept per detection (the stored state accepts no more).
MAX_EVIDENCE = 256
#: User signatures checked between two cancellation polls.
USER_POLL_EVERY = 64
#: Content bytes searched for marker strings (the start of a larger file).
MAX_MARKER_SCAN = 256 * 1024 * 1024
#: Bytes one C-level search covers at most: longer buffers are searched in windows (overlapping by the
#: longest possible match), so no single call holds the GIL for long; results equal one whole-buffer search.
SCAN_WINDOW = 1 << 20
#: Bytes that the user ``content`` signatures of one triage search in total (about a minute of searching);
#: the signatures left when it is used up are not checked, and their number is reported.
CONTENT_SEARCH_BUDGET = 64 * 1024 * 1024 * 1024
#: Bytes of the .NET #Strings and #US heaps searched for protector names.
MAX_HEAP_SCAN = 16 * 1024 * 1024
_HEX = frozenset(b"0123456789abcdef")
_ELECTRON_VERSION = re.compile(rb"Chrome/(\d{1,4}(?:\.\d{1,6}){1,3}) Electron/(\d{1,4}(?:\.\d{1,6}){1,3})")
#: Longest match of _ELECTRON_VERSION (the window overlap of its search).
_ELECTRON_REACH = 67
#: The .NET apphost bundle signature (dotnet/runtime: the SHA-256 of ".net core bundle").
_DOTNET_BUNDLE = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
_GHC_VERSION = re.compile(rb"GHC version\x00{1,16}(\d{1,2}\.\d{1,2}(?:\.\d{1,4}){0,2})\x00")
#: Longest match of _GHC_VERSION.
_GHC_REACH = 43
_GCC_RUNTIMES = frozenset({
    "libgcc_s_dw2-1.dll", "libgcc_s_seh-1.dll", "libgcc_s_sjlj-1.dll", "libstdc++-6.dll", "libwinpthread-1.dll",
})
_LLVM_RUNTIMES = frozenset({"libc++.dll", "libunwind.dll"})
_BORLAND_MEMORY_MANAGER = "borlndmm.dll"
#: Run-time DLLs of further toolchains: (detection name, confidence, what the DLL is).
_TOOLCHAIN_RUNTIMES: Mapping[str, Tuple[str, float, str]] = MappingProxyType({
    "swiftcore.dll": ("Swift", 0.8, "Swift runtime"),
    "libmmd.dll": ("Intel C++/Fortran", 0.6, "Intel math library"),
    "svml_dispmd.dll": ("Intel C++/Fortran", 0.6, "Intel short vector math library"),
    "libifcoremd.dll": ("Intel Fortran", 0.8, "Intel Fortran runtime"),
})
_GFORTRAN = re.compile(r"^libgfortran-\d{1,2}\.dll$")
#: The ReadyToRun header signature "RTR" (dotnet/runtime, docs/design/coreclr/botr/readytorun-format.md).
_READYTORUN_SIGNATURE = 0x00525452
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
#: Added to the evidence of a version information marker whose key says less than its detection name.
_VERSION_INFO_NOTES: Mapping[str, str] = MappingProxyType({
    "Squirrel installer": " (marks a Squirrel-aware application, which can be the installed app as well as its "
                          "installer)",
})
_OVERLAY_DETECTIONS: Mapping[str, Tuple[str, str, float]] = MappingProxyType({
    "nsis": ("NSIS", CATEGORY_INSTALLER, 0.9),
    "inno": ("Inno Setup", CATEGORY_INSTALLER, 0.8),
    "7z-sfx": ("7-Zip SFX", CATEGORY_INSTALLER, 0.9),
    "7z": ("7-Zip SFX", CATEGORY_INSTALLER, 0.6),
    "rar": ("WinRAR SFX", CATEGORY_INSTALLER, 0.7),
    "zip": ("ZIP self-extractor", CATEGORY_INSTALLER, 0.5),
    "cab": ("CAB self-extractor", CATEGORY_INSTALLER, 0.6),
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

    def add(self, name: str, category: str, confidence: float, evidence: str) -> None:
        if name not in self._evidence:
            self._order.append(name)
            self._category[name] = category
            self._evidence[name] = []
        if len(self._evidence[name]) < MAX_EVIDENCE and all(text != evidence for text, _ in self._evidence[name]):
            self._evidence[name].append((evidence, confidence))

    def has(self, name: str) -> bool:
        return name in self._evidence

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


# ---------------------------------------------------------------------------
# sections, imports, linker
# ---------------------------------------------------------------------------

_SECTION_LOOKUP: Mapping[str, SectionSignature] = MappingProxyType({
    alias.lower(): signature for signature in SECTION_SIGNATURES for alias in signature.section_names
})


def _check_sections(pe: PEInfo, found: _Collector) -> None:
    for section in pe.sections:
        signature = _SECTION_LOOKUP.get(section.short_name.lower())
        if signature is not None:
            found.add(signature.name, signature.category, signature.confidence,
                      f"section named {section.short_name}")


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
        elif lower in _TOOLCHAIN_RUNTIMES:
            name, confidence, what = _TOOLCHAIN_RUNTIMES[lower]
            found.add(name, CATEGORY_COMPILER, confidence, f"imports {dll.name} ({what})")
        elif _GFORTRAN.match(lower):
            found.add("GNU Fortran", CATEGORY_COMPILER, 0.8, f"imports {dll.name} (GNU Fortran runtime)")
        elif _library(lower) in _MSVC_RUNTIME_LOOKUP:
            found.add(MSVC, CATEGORY_COMPILER, 0.6, f"imports {dll.name} ({_MSVC_RUNTIME_LOOKUP[_library(lower)]} runtime)")
        if any("sysinit@@" in name.lower() for name in names):
            found.add(DELPHI, CATEGORY_COMPILER, 0.8, f"imports SysInit symbols from {dll.name}")


def _check_exports(pe: PEInfo, found: _Collector) -> None:
    exports = pe.exports
    if exports is not None and any(item.name == "DotNetRuntimeDebugHeader" for item in exports.functions):
        found.add(".NET Native AOT", CATEGORY_COMPILER, 0.9,
                  "exports DotNetRuntimeDebugHeader (the debugger header of the Native AOT runtime)")


def _check_linker(pe: PEInfo, rich: Optional[RichHeader], rich_known: bool, found: _Collector) -> None:
    header = pe.optional_header
    major, minor = header.major_linker_version, header.minor_linker_version
    version = header.linker_version
    if rich is not None:
        found.add(MSVC, CATEGORY_COMPILER, 0.7, "Rich header present (written by Microsoft link.exe)")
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
    if major == 2 and not found.has(DELPHI):
        found.add(GCC_NAME, CATEGORY_COMPILER, 0.4, f"linker version {version} (GNU ld)")


# ---------------------------------------------------------------------------
# content: markers and versions
# ---------------------------------------------------------------------------

Poll = Callable[[], None]


def _find(data: bytes, needle: bytes, start: int = 0, end: Optional[int] = None,
          poll: Optional[Poll] = None) -> int:
    """``data.find(needle, start, end)`` (for ``start >= 0``) searched in windows of :data:`SCAN_WINDOW` bytes.

    Each window is extended by ``len(needle) - 1`` bytes, so an occurrence
    that starts in it is found whole and the first hit is the leftmost one:
    the result equals the single whole-buffer call.  ``poll`` is called before
    every window after the first.
    """
    stop = len(data) if end is None else max(0, min(end, len(data)))
    first = position = max(0, start)
    if not needle:
        return data.find(needle, position, stop)
    while position < stop:
        if poll is not None and position > first:
            poll()
        window = min(stop, position + SCAN_WINDOW)
        found = data.find(needle, position, min(stop, window + len(needle) - 1))
        if found >= 0:
            return found
        position = window
    return -1


def _search(pattern: re.Pattern[bytes], reach: int, data: bytes, start: int = 0, end: Optional[int] = None,
            poll: Optional[Poll] = None) -> Optional[re.Match[bytes]]:
    """``pattern.search(data, start, end)`` in windows of :data:`SCAN_WINDOW` bytes.

    ``reach`` is the longest possible match of ``pattern`` (which must not
    look behind its start or past its end); each window is extended by
    ``reach - 1`` bytes and only a match that starts inside the window is
    accepted, so the result equals the single whole-buffer search.  ``poll``
    is called before every window after the first.
    """
    stop = len(data) if end is None else max(0, min(end, len(data)))
    first = position = max(0, start)
    while position < stop:
        if poll is not None and position > first:
            poll()
        window = position + SCAN_WINDOW
        if window >= stop:
            return pattern.search(data, position, stop)
        found = pattern.search(data, position, min(stop, window + reach - 1))
        if found is not None and found.start() < window:
            return found
        position = window
    return None


def _header_limit(pe: PEInfo, size: int) -> int:
    first_raw = min((s.pointer_to_raw_data for s in pe.sections if s.size_of_raw_data), default=0)
    return min(size, max(pe.optional_header.size_of_headers, first_raw), 0x10000)


def _rustc_commit(data: bytes, poll: Optional[Poll] = None) -> Optional[str]:
    """The commit hash in ``/rustc/<40 hex digits>/`` (or the backslash form) from panic locations."""
    for needle, separator in ((b"/rustc/", 0x2F), (b"\\rustc\\", 0x5C)):
        position = _find(data, needle, poll=poll)
        tries = 0
        while position >= 0 and tries < 64:
            tries += 1
            digits = data[position + len(needle):position + len(needle) + 41]
            if len(digits) == 41 and digits[40] == separator and all(value in _HEX for value in digits[:40]):
                return digits[:40].decode("ascii")
            position = _find(data, needle, position + 1, poll=poll)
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


def go_version(pe: PEInfo, data: bytes, poll: Optional[Poll] = None) -> str:
    """The Go version (``go1.21.5``) from the build-information header ("" when absent or unreadable)."""
    position = _find(data, b"\xff Go buildinf:", poll=poll)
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


def _scan(data: bytes) -> bytes:
    """The part of the file searched for markers (a copy of the first MAX_MARKER_SCAN bytes of a larger file)."""
    return data[:MAX_MARKER_SCAN] if len(data) > MAX_MARKER_SCAN else data


def _check_markers(pe: PEInfo, scan: bytes, overlay: OverlayInfo, found: _Collector,
                   poll: Optional[Poll] = None) -> None:
    """Marker strings and versions in ``scan`` (the result of :func:`_scan`)."""
    header_limit = _header_limit(pe, len(scan))
    overlay_start = pe.overlay_offset if pe.overlay_offset is not None else len(scan)
    for marker in CONTENT_MARKERS:
        low, high = {"headers": (0, header_limit), "overlay": (overlay_start, len(scan))}.get(marker.scope, (0, len(scan)))
        position = _find(scan, marker.needle, low, high, poll)
        if position < 0:
            continue
        text = marker.description
        if marker.name == "Inno Setup" and marker.needle.startswith(b"Inno"):
            version = scan[position + len(marker.needle):position + len(marker.needle) + 16].split(b")", 1)[0]
            if version and all(0x20 <= value < 0x7F for value in version):
                text += f" (version {version.decode('ascii')})"
        found.add(marker.name, marker.category, marker.confidence, text)
    if found.has(GHC):
        ghc = _search(_GHC_VERSION, _GHC_REACH, scan, poll=poll)
        if ghc:
            found.add(GHC, CATEGORY_COMPILER, 0.1, f"GHC version {ghc.group(1).decode('ascii')} (from the runtime "
                                                   "information)")
    commit = _rustc_commit(scan, poll)
    if commit is not None:
        found.add("Rust", CATEGORY_COMPILER, 0.8, f"rustc source path in the file (rustc commit {commit})")
    version = go_version(pe, scan, poll)
    if version:
        found.add("Go", CATEGORY_COMPILER, 0.1, f"Go version {version} (from the build information)")
    match = _search(_ELECTRON_VERSION, _ELECTRON_REACH, scan, poll=poll)
    if match:
        found.add("Electron", CATEGORY_BUNDLER, 0.9,
                  f"build string Electron {match.group(2).decode()} (Chrome {match.group(1).decode()})")
    position = _find(scan, _DOTNET_BUNDLE, poll=poll)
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
        if overlay.version:
            text += f" (version {overlay.version})"
        found.add(name, category, confidence, text)
    elif overlay.pyinstaller is not None:
        found.add("PyInstaller", CATEGORY_BUNDLER, 0.9, "PyInstaller archive cookie at the end of the file")
    cookie = overlay.pyinstaller
    if cookie is not None and cookie.python_version:
        library = f" ({cookie.python_library})" if cookie.python_library else ""
        found.add("PyInstaller", CATEGORY_BUNDLER, 0.9,
                  f"archive cookie: Python {cookie.python_version}{library}, archive of {cookie.archive_length:,} "
                  f"bytes, table of contents of {cookie.toc_length:,} bytes")


# ---------------------------------------------------------------------------
# .NET metadata and resources
# ---------------------------------------------------------------------------

def _heap(pe: PEInfo, view: memoryview, name: str) -> bytes:
    location = pe.clr.stream(name) if pe.clr is not None else None
    if location is None:
        return b""
    offset, size = location
    return bytes(view[offset:offset + min(size, MAX_HEAP_SCAN)])


def _check_dotnet(pe: PEInfo, data: Optional[bytes], scan: Optional[bytes], found: _Collector,
                  poll: Optional[Poll] = None) -> None:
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
    if scan is None:
        scan = _scan(data)
    view = ByteReader(data).view
    native_rva = clr.managed_native_header[0]
    native = pe.rva_to_offset(native_rva) if native_rva else None
    if native is not None and native + 8 <= len(view) and struct.unpack_from("<I", view, native)[0] == _READYTORUN_SIGNATURE:
        major, minor = struct.unpack_from("<HH", view, native + 4)
        found.add(".NET ReadyToRun", CATEGORY_COMPILER, 0.9,
                  f"the CLR header's ManagedNativeHeader points at a ReadyToRun header (format {major}.{minor}): "
                  "the assembly carries precompiled native code")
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
    position = _find(scan, b"ConfuserEx v", poll=poll)
    if position >= 0:
        raw = scan[position + 12:position + 32]
        version = re.match(rb"[0-9][0-9.]*[0-9]", raw)
        found.add("ConfuserEx", CATEGORY_PROTECTOR, 0.9,
                  "ConfuserEx version string" + (f" v{version.group(0).decode()}" if version else ""))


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
        if name == "NODE_SEA_BLOB":
            found.add("Node.js single executable", CATEGORY_BUNDLER, 0.9,
                      "resource named NODE_SEA_BLOB (the injected single executable application blob)")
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
                found.add(name, category, confidence,
                          f"version information {key} = {value[:80]!r}{_VERSION_INFO_NOTES.get(name, '')}")
                break


def _check_user(pe: PEInfo, data: Optional[bytes], scan: Optional[bytes], chain: Optional[EntryChain],
                database: UserDatabase, found: _Collector, poll: Optional[Poll] = None) -> int:
    """Match the user signatures; returns how many ``content`` signatures the search budget left unchecked.

    Every distinct ``content`` string is searched once (signatures that share
    it share the result), and the bytes searched in total are capped by
    :data:`CONTENT_SEARCH_BUDGET`.
    """
    codes = chain.code if chain is not None and chain.code else (pe.entry_bytes,)
    if data is not None and scan is None:
        scan = _scan(data)
    section = pe.entry_section
    region = b""
    if data is not None and section is not None:
        start, end = pe.section_raw_range(section)
        region = data[start:min(end, start + MAX_SECTION_SCAN)]
    names = {item.short_name.lower() for item in pe.sections}
    source = database.source or "the user signature file"
    searched = 0
    unchecked = 0
    contains: Dict[bytes, bool] = {}
    for number, signature in enumerate(database.signatures):
        if poll is not None and number and number % USER_POLL_EVERY == 0:
            poll()
        evidence = ""
        if signature.pattern is not None:
            if signature.ep_only:
                if any(signature.pattern.matches(code) for code in codes):
                    evidence = "entry point matches"
            elif region and signature.pattern.search(region, limit=256) >= 0:
                evidence = f"section {section.name} contains"  # type: ignore[union-attr]
        if not evidence and signature.section and signature.section.lower() in names:
            evidence = f"section named {signature.section} matches"
        if not evidence and signature.content and scan is not None:
            hit = contains.get(signature.content)
            if hit is None and searched >= CONTENT_SEARCH_BUDGET:
                unchecked += 1
            elif hit is None:
                position = _find(scan, signature.content, poll=poll)
                searched += len(scan) if position < 0 else position + len(signature.content)
                hit = contains[signature.content] = position >= 0
            if hit:
                evidence = "file contains"
        if evidence:
            found.add(signature.name, signature.category, signature.confidence,
                      f"{evidence} a user signature from {source}")
    return unchecked


def detect_packer_compiler(pe: PEInfo, data: Optional[Buffer] = None, *,
                           user_signatures: Optional[UserDatabase] = None,
                           chain: Optional[EntryChain] = None,
                           overlay: Optional[OverlayInfo] = None,
                           poll: Optional[Poll] = None,
                           unchecked: Optional[List[int]] = None) -> List[Detection]:
    """Detections for ``pe``, strongest first.

    Without ``data`` only header-level evidence is used (section names,
    imports, linker version, CLR header flags, user signatures at the entry
    point).  With the file content the jump chain from the entry point, the
    Rich header, resources, .NET metadata, the overlay and the content
    markers are checked as well.  ``chain`` and ``overlay`` may be passed
    when the caller already has them.  Content is searched in windows of
    :data:`SCAN_WINDOW` bytes; ``poll`` is called between windows (an
    exception it raises, for example to cancel, propagates).  When
    ``unchecked`` is given, the number of user ``content`` signatures that
    :data:`CONTENT_SEARCH_BUDGET` left unchecked is appended to it.
    """
    found = _Collector()
    content: Optional[bytes] = None
    scan: Optional[bytes] = None
    if data is not None:
        content = data if isinstance(data, bytes) else bytes(ByteReader(data).view)
        scan = _scan(content)  # one copy of the searched part, shared by every content search
        if chain is None:
            chain = follow_entry(pe, content)
    _check_sections(pe, found)
    _check_imports(pe, found)
    _check_exports(pe, found)
    _check_dotnet(pe, content, scan, found, poll)
    _check_resources(pe, content, found)
    rich: Optional[RichHeader] = None
    if content is not None:
        try:
            rich = parse_rich_header(content)
        except ParseError:
            rich = None
        if overlay is None:
            overlay = classify_overlay(content, pe.overlay_offset) if pe.overlay_offset is not None else OverlayInfo()
        _check_markers(pe, scan if scan is not None else _scan(content), overlay, found, poll)
    if user_signatures is not None:
        skipped = _check_user(pe, content, scan, chain, user_signatures, found, poll)
        if unchecked is not None:
            unchecked.append(skipped)
    _check_linker(pe, rich, content is not None, found)
    return found.result()
