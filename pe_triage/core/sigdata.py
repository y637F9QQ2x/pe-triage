"""The built-in identifiers used by :mod:`.signatures`.

Every entry is a single identifying name or string (a section name, a magic
string, a resource or attribute name) that the tool in question writes into
the files it produces, and each one can be checked in a named public primary
source: the tool's own documentation or its own published source code, or a
public format specification.  ``PROVENANCE.md`` next to this file names the
source of every entry.  No byte patterns of third-party code (packer or
protector stubs, compiler start-up code) and nothing taken from third-party
signature databases is included; such signatures can be loaded by the user
(see :mod:`.userdb`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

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
    "MSVC",
    "DOTNET",
    "GHC",
    "NIM",
    "D_NAME",
    "SectionSignature",
    "Marker",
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
GCC_NAME = "GCC (MinGW/Cygwin)"
MSVC = "Microsoft Visual C++"
DOTNET = ".NET assembly"
GHC = "GHC (Haskell)"
NIM = "Nim"
D_NAME = "D (DMD/LDC)"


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


def _s(name: str, category: str, confidence: float, *names: str) -> SectionSignature:
    return SectionSignature(name, category, confidence, tuple(names))


SECTION_SIGNATURES: Tuple[SectionSignature, ...] = (
    _s("UPX", CATEGORY_PACKER, 0.8, "UPX0", "UPX1", "UPX2"),
    _s("NSIS", CATEGORY_INSTALLER, 0.8, ".ndata"),
    _s("WiX Burn bootstrapper", CATEGORY_INSTALLER, 0.95, ".wixburn"),
    _s(D_NAME, CATEGORY_COMPILER, 0.6, ".minfo", "._deh"),
)

B, I = CATEGORY_BUNDLER, CATEGORY_INSTALLER

CONTENT_MARKERS: Tuple[Marker, ...] = (
    Marker(b"UPX!", "UPX", CATEGORY_PACKER, 0.6, "UPX! magic in the PE headers", "headers"),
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
    Marker(b"Z\x00I\x00G\x00_\x00D\x00E\x00B\x00U\x00G\x00_\x00C\x00O\x00L\x00O\x00R\x00", "Zig", CATEGORY_COMPILER,
           0.85, "Zig runtime variable ZIG_DEBUG_COLOR"),
    Marker(b"Open Watcom", "Watcom C/C++", CATEGORY_COMPILER, 0.7, "Open Watcom run-time copyright"),
    Marker(b"MEI\x0c\x0b\x0a\x0b\x0e", "PyInstaller", B, 0.9, "PyInstaller archive cookie"),
    Marker(b"\xef\xbe\xad\xdeNullsoftInst", "NSIS", I, 0.9, "NSIS installer header"),
    Marker(b"Inno Setup Setup Data (", "Inno Setup", I, 0.9, "Inno Setup setup data header"),
    Marker(b"rDlPtS", "Inno Setup", I, 0.85, "Inno Setup loader offset table (rDlPtS)"),
    Marker(b";!@Install@!UTF-8!", "7-Zip SFX", I, 0.9, "7-Zip SFX configuration block"),
    # every Node.js and Electron build carries the blob name and the unflipped fuse (":0") in its own SEA code;
    # only the fuse flipped to ":1" (or a resource named NODE_SEA_BLOB, see signatures.py) marks an injected blob
    Marker(b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1", "Node.js single executable", B, 0.9,
           "Node.js SEA fuse flipped (a blob was injected)"),
    Marker(b"NODE_SEA_BLOB", "Node.js single executable", B, 0.2,
           "Node.js SEA blob name (also present in every Node.js build without a blob)"),
    Marker(b"pkg/prelude/bootstrap.js", "pkg (Node.js)", B, 0.9, "vercel/pkg bootstrap path"),
    Marker(b"<nexe~~sentinel>", "nexe (Node.js)", B, 0.9, "nexe sentinel"),
    Marker(b"electron.asar", "Electron", B, 0.6, "Electron archive name electron.asar"),
    Marker(b">\x00A\x00U\x00T\x00O\x00H\x00O\x00T\x00K\x00E\x00Y\x00 \x00S\x00C\x00R\x00I\x00P\x00T\x00<\x00", "AutoHotkey",
           B, 0.9, "compiled AutoHotkey script resource name"),
)

# strings in the .NET metadata #Strings heap (identifiers) or, UTF-16 encoded, in the #US heap
DOTNET_MARKERS: Tuple[Marker, ...] = (
    Marker(b"ConfusedByAttribute", "ConfuserEx", CATEGORY_PROTECTOR, 0.95, "attribute ConfusedByAttribute"),
    Marker(b"costura.costura.dll.compressed", "Costura.Fody", B, 0.95, "embedded resource costura.costura.dll.compressed"),
)

# substrings of version information values (case-insensitive) or names of version information keys
VERSION_INFO_MARKERS: Tuple[Tuple[str, str, str, float], ...] = (
    # the key marks a Squirrel-aware application (any app updated through Squirrel), not only its installer
    ("SquirrelAwareVersion", "Squirrel installer", I, 0.3),
)

del B, I
