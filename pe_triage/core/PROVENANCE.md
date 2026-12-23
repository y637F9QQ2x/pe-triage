# Provenance of the bundled data

The core has no `data/` directory; its tables are Python modules next to this
file. No byte patterns of third-party code (packer or protector stubs,
compiler start-up code, protector-generated IL) and nothing copied from a
third-party signature database (such as PEiD's `userdb.txt` or the
Detect It Easy databases) is included. Users who are entitled to use such
signature files can load them through the `pe_triage.signatureFile` setting;
they are never bundled.

## `ordinals.py`: pefile ordinal tables

- Origin: the `ordlookup` package of
  [pefile](https://github.com/erocarrera/pefile) 2024.8.26 by Ero Carrera (the
  tables for `oleaut32.dll`, `ws2_32.dll` and `wsock32.dll`). They are copied
  unchanged so that the imphash matches pefile's `get_imphash()`.
- License: MIT, `Copyright (c) 2004-2024 Ero Carrera`. The full notice is
  repeated in the docstring of `ordinals.py`; the version is
  `ordinals.PEFILE_VERSION`.
- Generator: `tools/gen_ordinals.py` (development only, never imported at run
  time). With pefile installed, run `python tools/gen_ordinals.py` from the
  repository root; it rewrites `ordinals.py` with the installed pefile's
  version, license text and tables.
- The character sets in `imphash.py` that decide which DLL and function names
  take part in the hash reproduce pefile's rules (MIT, same notice) for the
  same reason.

## `sigdata.py`, `signatures.py` and `overlay.py`: built-in identifiers

Every built-in identifier is a single name, string or magic number that the
named tool writes into the files it produces, or that a public format
specification defines. Each one was checked against the public primary source
below; only the identifier itself is used (no code, no tables, no
documentation text), and the matching code is this project's own.

| Detection | Identifiers | Public source |
|---|---|---|
| UPX | section names `UPX0`, `UPX1`, `UPX2`; the `UPX!` magic in the headers | UPX source code, `src/pefile.cpp` and `src/conf.h` (github.com/upx/upx; GPL-2.0-or-later, only the names are used; the pack header is not decoded) |
| NSIS | section name `.ndata`; installer header `0xDEADBEEF` followed by `NullsoftInst` | NSIS source, `Source/exehead/fileform.h` and `SCons/Config/linker_script` (zlib/libpng license) |
| WiX Burn bootstrapper | section name `.wixburn`; attached containers are cabinets | WiX Toolset Burn engine source and documentation (github.com/wixtoolset/wix) |
| D (DMD/LDC) | section names `.minfo`, `._deh` | D runtime, `druntime/src/rt/sections_win64.d` (Boost Software License 1.0) |
| Go | `\xff Go buildinf:` and its header layout, `\xff Go build ID: "`, `runtime.main`, linker version 3.0 | Go source, `src/debug/buildinfo`, `cmd/internal/buildid` and `cmd/link` (BSD-3-Clause) |
| Delphi / C++Builder | unit name `SysInit` and `SysInit@@` imports, runtime packages (`*.bpl`), `borlndmm.dll` | Embarcadero DocWiki (System.SysInit, runtime packages, the shared memory manager) |
| GCC (MinGW/Cygwin) | `GCC: (` (the compiler's `.ident` string), `Mingw-w64 runtime failure`, run-time DLL names, linker version 2.x | GCC documentation of `#ident` and `-fno-ident`; mingw-w64 CRT `crt/pseudo-reloc.c` (public domain); GCC and mingw-w64 run-time library names; GNU binutils |
| Rust | `RUST_BACKTRACE`, the `unwrap()` panic messages, `/rustc/<commit>/` paths, `std-<hash>.dll` | Rust standard library documentation and source (MIT or Apache-2.0) |
| Nim | `fatal.nim`, `io.nim`, `NimMain`, `*.nim.c`, the SIGSEGV message | Nim documentation and run-time source (MIT) |
| GHC (Haskell) | the `+RTS --info` table, the RTS option messages, `GHC version` | GHC User's Guide and RTS source (BSD-3-Clause) |
| Zig | `ZIG_DEBUG_COLOR` (UTF-16) | Zig standard library, `std.io.tty` before 2023 (MIT) |
| Watcom C/C++ | `Open Watcom` | Open Watcom C run-time start-up code (Sybase Open Watcom Public License; only the name is used) |
| PyInstaller | archive cookie magic `MEI\014\013\012\013\016` and the cookie layout after it (archive length, table of contents offset and length, Python version, 64-byte Python library name, big-endian) | PyInstaller documentation of the CArchive format and its source (GPL-2.0-or-later with the bootloader exception; only the magic and the field layout are used, no code) |
| Inno Setup | `Inno Setup Setup Data (`, `rDlPtS`, `zlb\x1a` | Inno Setup source, `Projects/Src/Shared.Struct.pas` (Inno Setup License) |
| 7-Zip SFX | `;!@Install@!UTF-8!`; the 7z signature | 7-Zip documentation, `DOC/installer.txt` and `DOC/7zFormat.txt` of the LZMA SDK (public domain) |
| Node.js single executable | resource name `NODE_SEA_BLOB`; the fuse `NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2` flipped to `:1` | Node.js documentation, Single executable applications (MIT) |
| pkg (Node.js) | `pkg/prelude/bootstrap.js` | vercel/pkg source (MIT) |
| nexe (Node.js) | `<nexe~~sentinel>` | nexe source (MIT) |
| Electron | `electron.asar`; the `Chrome/x Electron/y` user agent | Electron documentation (MIT) |
| AutoHotkey | resource name `>AUTOHOTKEY SCRIPT<` | AutoHotkey documentation of compiled scripts and the Ahk2Exe source (GPL-2.0; only the name is used) |
| ConfuserEx | `ConfusedByAttribute`, `ConfuserEx v` | ConfuserEx source (MIT) |
| Costura.Fody | `costura.costura.dll.compressed`, `Costura.AssemblyLoader` | Costura source and documentation (MIT) |
| Squirrel installer | version information key `SquirrelAwareVersion` | Squirrel.Windows documentation, `docs/squirrel-events.md` (MIT) |
| py2exe | resource type `PYTHONSCRIPT` and its header bytes `12 34 56 78` (the little-endian tag 0x78563412) | py2exe source (MIT) |
| .NET single-file bundle, .NET application host | the 32-byte bundle signature | dotnet/runtime, `Microsoft.NET.HostModel` `Bundler.cs` (MIT) |
| .NET assembly, .NET mixed-mode assembly | the CLR header and its flags; `mscoree.dll!_CorExeMain` and `_CorDllMain` | ECMA-335 (Common Language Infrastructure) and Microsoft documentation |
| Visual Basic 5, Visual Basic 6 | `MSVBVM50.DLL`, `MSVBVM60.DLL` | Microsoft documentation of the Visual Basic run-time |
| Microsoft Visual C++ | run-time DLL names; linker versions and their Visual Studio releases and dates (`toolsets.py`) | Microsoft Learn (C run-time files, MSVC version numbers, Visual Studio release history) |
| Clang/LLVM | `libc++.dll`, `libunwind.dll`; linker version 14.0 written by lld-link | LLVM documentation and source (Apache-2.0 with LLVM exception) |
| Swift | run-time DLL `swiftCore.dll` | Swift documentation for Windows and the Swift runtime source (Apache-2.0 with Runtime Library Exception) |
| Intel C++/Fortran, Intel Fortran | run-time DLLs `libmmd.dll`, `svml_dispmd.dll`, `libifcoremd.dll` | Intel documentation of the redistributable libraries of the Intel C++ and Fortran compilers |
| GNU Fortran | run-time DLL `libgfortran-<N>.dll` | GCC documentation of the GNU Fortran run-time library (libgfortran) |
| .NET ReadyToRun | the ReadyToRun header signature `RTR` (0x00525452) reached through the CLR header's ManagedNativeHeader | dotnet/runtime, `docs/design/coreclr/botr/readytorun-format.md` (MIT) |
| .NET Native AOT | the export `DotNetRuntimeDebugHeader` | dotnet/runtime, the Native AOT runtime source (`src/coreclr/nativeaot/Runtime/DebugHeader.cpp`, MIT) |

Overlay magic numbers (`overlay.py`): ZIP (PKWARE APPNOTE), 7-Zip
(`7zFormat.txt`), RAR (RARLAB technote), Microsoft cabinet ([MS-CAB]), gzip
(RFC 1952), bzip2 (bzip2 documentation), xz (the xz file format
specification), PDF (ISO 32000), PNG (the PNG specification), OLE compound
files ([MS-CFB]), CodeView NB09/NB11 debug information (Microsoft's CodeView
symbol specification), DER/PKCS#7 data (ITU-T X.690, RFC 2315), a shebang line
followed by a ZIP archive (PEP 441), and PE images (Microsoft PE/COFF
specification). The overlay cookies (NSIS, Inno Setup, 7-Zip SFX) are listed
in the table above.

Media magic numbers (`overlay.py`, `MEDIA_MAGICS`; resources that start with
one are named in the report instead of being counted as high-entropy
payloads): PNG (the PNG specification), JPEG (ITU-T T.81 and the JFIF
specification), GIF (the GIF87a and GIF89a specifications), WebP, WAVE and AVI
in a RIFF container (Google's WebP container specification and Microsoft's
RIFF documentation), Ogg (RFC 3533), MP3 with an ID3v2 tag (the ID3v2
specification), WOFF and WOFF2 (the W3C recommendations) and binary MOF data
(`FOMB`, written by Microsoft's `mofcomp -B`; the format is documented by the
bmfdec project, github.com/pali/bmfdec, GPL-2.0; no code from it is used: the
magic, the compression type 1 and the compressed-size field followed by the
data were checked against the MOFDATA resources of Windows system drivers).
A magic alone does not name a format: each format's structure, as its own
specification above defines it (PNG chunks, the JPEG EOI marker, GIF blocks,
the RIFF, WOFF and WOFF2 length fields, the Ogg page CRC, the ID3v2 tag size),
must agree with the whole resource.

## `toolsets.py`: linker release dates

The first release month of each Microsoft linker version follows Microsoft's
public Visual Studio release history and the MSVC version numbers in
Microsoft's documentation.

## Parsers

The PE parser and the anomaly checks follow Microsoft's public PE/COFF
specification and the Windows SDK documentation; the CLR parser follows
ECMA-335; the Rich header is decoded as described in Daniel Pistelli's
public article "Microsoft's Rich Signature (undocumented)" (NTCore).
No code from other projects is used.
