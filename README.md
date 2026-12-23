# PE Anomaly Triage

First-look triage of Windows PE files in Binary Ninja: an anomaly score from
more than 100 structural and statistical checks, the compiler, run-time,
installer and bundler where the file names them, the decoded Rich header,
imphash, TLS callbacks, resources, the overlay and the signature table, from
one command.

The report opens in a Binary Ninja report tab (addresses are links into the
view), is stored in the analysis database and can be exported as JSON or
Markdown. Everything runs locally in pure Python; nothing is sent anywhere.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Install](#install)
- [Usage](#usage)
- [Settings](#settings)
- [What is detected](#what-is-detected)
- [User signatures](#user-signatures)
- [Anomaly checks](#anomaly-checks)
- [Rich header, imphash, checksum and TLS](#rich-header-imphash-checksum-and-tls)
- [Stored data and export](#stored-data-and-export)
- [Robustness and security](#robustness-and-security)
- [Limitations](#limitations)
- [Prior art](#prior-art)
- [Development](#development)
- [Repository layout](#repository-layout)
- [License](#license)

## Features

**Triage file** reads the file behind the open view and reports:

- more than 100 structural and statistical anomaly checks, combined into a
  0-100 score;
- compilers, run-times, installers and bundlers, each with the evidence that
  matched: imports and delay-load imports of documented run-time libraries,
  the presence of a Rich header and the linker version, .NET metadata (two
  open-source protector and bundler names, mixed-mode flags), resources
  (version information, script resources), the overlay type, a few section
  names and identifying strings that the tools themselves write, with the
  version where the file carries one (Go, Inno Setup, Electron, ConfuserEx,
  GHC, the rustc commit);
- optional user signatures (PEiD-style `userdb.txt` or JSON), also compared
  at the code the entry point jumps to;
- the decoded Rich header (product ids, builds and counts) with a check of
  its checksum and padding;
- the import hash (imphash), computed the same way as pefile;
- TLS callbacks, which it also turns into named functions where the view
  has none yet;
- section, resource, overlay and whole-file entropy, the overlay type, the
  version information, the manifest's execution level, exports, the
  certificate table, the PE checksum and the PDB path.

No packer or protector byte signatures are built in (see
[Limitations](#limitations)). UPX is recognised by its section names and its
`UPX!` magic; other packing shows in the anomalies it causes (high entropy,
few imports, writable code) and can be named through your own signature file.

**Triage folder...** does the same for every PE file in a folder (without
opening them in Binary Ninja or changing any database) and shows a table
sorted by anomaly score; **Export folder triage...** saves that table as CSV,
JSON or Markdown.

## Requirements

- Binary Ninja 6.0 (build 10601) or later.
- Python 3.10 or newer for Binary Ninja's Python plugins.
- No third-party Python packages.

## Install

Use the Extension Manager (`Plugins > Manage Extensions`) once the plugin is
listed there. To install manually, copy or clone this repository into the
Binary Ninja user plugin folder (`Plugins > Open Plugin Folder...`) and restart
Binary Ninja. The name of the folder does not matter. If the plugin cannot be
loaded (for example because of an incompatible Binary Ninja API), the reason
is written to the Binary Ninja log instead of the menu silently missing.

## Usage

All commands are in the `Plugins > PE Triage` menu. Commands that need a
stored report are enabled only when the database holds one; **Triage file**
is enabled for PE views and for views of files that start with `MZ`.

| Command | What it does |
|---|---|
| Plugins > PE Triage > Triage file | Reads the file behind the view (the raw parent of a PE view), runs all checks as a cancellable background task, annotates the view, stores the report and opens it in a report tab. A second run for the same binary is refused while one is going on. Errors are shown in a message box and logged with the full traceback. |
| Plugins > PE Triage > Show stored report | Opens the report stored by the last run (headless: logs it as text). If the stored report cannot be read, the message says why. |
| Plugins > PE Triage > Export report as JSON... | Writes the stored report to a JSON file. |
| Plugins > PE Triage > Export report as Markdown... | Writes the stored report as a Markdown document. |
| Plugins > PE Triage > Clear annotations... | Asks first, then removes the PE Triage comment lines, tags and the stored report. When the stored report cannot be read (corrupt, or written by a newer version), the `[PE Triage]` comment lines and `PE Triage` tags are looked up in the whole view instead. The message counts only the lines and tags that were actually removed. Comments and tags can be restored with Undo; the stored report only by triaging again. Functions and names created for TLS callbacks are kept. |
| Plugins > PE Triage > Triage folder... | Asks for a folder and triages every PE file in it and its subfolders (at most 5000 files; the first further file and unreadable subfolders are listed as skipped, and the summary says how many further files, at least, were not examined; files that do not start with `MZ` are ignored and counted) without opening them; shows a table sorted by anomaly score. Nothing is written to any database or file. A file whose triage fails (for example with `MemoryError`) is listed as skipped with the reason and the run goes on; an error that stops the run is shown in a message box, and the files triaged until then are still listed (also after a cancel). |
| Plugins > PE Triage > Export folder triage... | Writes the table of the last folder triage of this session to a file: CSV (one row per file, all detections and anomalies; cells that a spreadsheet would read as a formula are prefixed with `'`), JSON (`"format": "pe-triage-batch"`) or Markdown, chosen by the extension of the file name (CSV without one). Enabled once a folder has been triaged; the table is kept until Binary Ninja exits. |

In a PE view, **Triage file** also (as configured in the settings):

- writes a comment with the summary at the entry point, for example
  `[PE Triage] entry point; anomaly score 65/100; packer: UPX (0.96); compiler: Microsoft Visual C++`
  (detections below 0.50 are marked "possible"; every category gets its own
  label);
- writes a comment at the code the entry point jumps to;
- for every TLS callback, creates a function if there is none, names it
  `tls_callback_N` (N counted from 0, as in the report) if the address has no
  symbol, and adds the comment `TLS callback N (N+1 of M), runs before the
  entry point`; in a PE view, Binary Ninja's PE loader has already created
  functions named `_TLS_Entry_<n>` at the callbacks backed by file data, and
  those names are kept;
- adds `PE Triage` tags (listed in the Tags sidebar) at the entry point, its
  jump target, the TLS callbacks, high-entropy sections and resources that
  hold a PE image or a high-entropy payload (not images, audio, fonts or
  binary MOF data of a recognised format).

Existing comment text, functions and symbols are never replaced; only lines
starting with `[PE Triage]` and tags of the `PE Triage` type are added or
replaced. A new run removes the previous run's `[PE Triage]` lines and tags at
addresses it does not annotate (for example a section below a raised
threshold, or all of them when comments or tags are now disabled), so the view
matches the stored report; TLS callback functions and names are kept. One run
is one undo step. Addresses follow a rebased view, also in the report tab,
which lists the annotated addresses under "Annotations applied"; the log line
counts them. Other views (such as a Raw view of a PE file) get the report but
no annotations; a file that is not a PE image gets a report with the reason
and its hashes.

The report header names the triage time, the PE Triage version, the entropy
threshold and the user signature file that were used, so a stored report shows
whether it is still current. When a limit cut a search short, the header also
says so (content markers searched only in the first 256 MiB of a larger file,
user content signatures left unchecked by the search budget), and the same
notes are logged at warn level, together with an incomplete imphash.

## Settings

Settings are under `Settings > PE Triage` and are stored per user (not per
project or per database).

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `pe_triage.addComments` | Add comments | true | Comment the entry point, the code it jumps to and every TLS callback. |
| `pe_triage.addTags` | Add tags | true | Add `PE Triage` tags at the entry point, its jump target, TLS callbacks, high-entropy sections and suspicious resources. |
| `pe_triage.defineTlsCallbacks` | Define TLS callbacks | true | Create functions at TLS callbacks that have none, and name them `tls_callback_N` when they have no symbol. |
| `pe_triage.entropyThreshold` | Entropy threshold | 7.2 | Entropy in bits per byte (0-8) from which a section, resource or the overlay counts as compressed or encrypted. |
| `pe_triage.maxFileSizeMiB` | Maximum file size (MiB) | 256 | Files larger than this many MiB (1-4096) are not triaged; the message names the file size and this setting. |
| `pe_triage.signatureFile` | User signature file | empty | Optional PEiD-style `userdb.txt` or JSON signature file checked in addition to the built-in identifiers (see [User signatures](#user-signatures)). The setting has a button that opens a file dialog. When the file cannot be loaded, **Triage file** and **Triage folder...** show a warning with the reason (and run with the built-in identifiers). |
| `pe_triage.runOnOpen` | Triage on open | false | Triage PE views automatically when their initial analysis completes, unless a report is already stored. Such runs apply the annotations enabled above and store the report, so the database is modified and Binary Ninja asks to save it. A summary is logged; no report tab or message box opens (problems are logged). |

## What is detected

Every detection has a name, a category (`packer`, `protector`, `compiler`,
`installer`, `bundler`, `tool` or `user`), a confidence and the list of
evidence that matched. Evidence for the same name is combined as
`1 - prod(1 - c)`, rounded to two decimals and capped at 0.99. The confidences
are fixed weights chosen for ranking, not measured probabilities; the report
says so under the table, and values below 0.50 are labelled "possible".

Every built-in identifier below is a single name, string or magic number that
the tool writes into the files it produces, or that a public format
specification defines; `pe_triage/core/PROVENANCE.md` names the public source
of each one. No byte patterns of packer stubs, protector stubs or compiler
start-up code are built in.

### Section names

Exact matches of the stored 8-byte section name (ignoring case):

| Detection | Category | Confidence | Section names |
|---|---|---|---|
| UPX | packer | 0.8 | `UPX0`, `UPX1`, `UPX2` |
| NSIS | installer | 0.8 | `.ndata` |
| WiX Burn bootstrapper | installer | 0.95 | `.wixburn` |
| D (DMD/LDC) | compiler | 0.6 | `.minfo`, `._deh` |

Sections with blank or unprintable names are reported by the anomaly
`unusual_section_names`, not attributed to a tool.

### Imports, headers and the Rich header

| Detection | Evidence |
|---|---|
| .NET assembly | a valid CLR header (0.9; the evidence names the runtime, metadata version and flags); together with a valid CLR header, imports `mscoree.dll!_CorExeMain` or `_CorDllMain` (0.9). The import alone is no evidence: native code can import the stub to pass for .NET, which raises the anomaly `mscoree_import_without_clr` instead |
| .NET mixed-mode assembly | the CLR header's ILONLY flag is clear (0.6; native code, C++/CLI or precompiled; NATIVE_ENTRYPOINT is named) |
| .NET ReadyToRun | the CLR header's ManagedNativeHeader points at a ReadyToRun header (signature `RTR`; 0.9, with the format version): the assembly carries precompiled native code |
| Visual Basic 6, Visual Basic 5 | imports `MSVBVM60.DLL` or `MSVBVM50.DLL` (0.9) |
| Delphi / C++Builder | imports a Borland package (`*.bpl`, 0.7), `borlndmm.dll` (0.6) or a `SysInit@@` symbol (0.8) |
| GCC (MinGW/Cygwin) | imports a GCC runtime DLL: `libgcc_s_dw2-1.dll`, `libgcc_s_seh-1.dll`, `libgcc_s_sjlj-1.dll`, `libstdc++-6.dll`, `libwinpthread-1.dll` (0.7); linker major version 2 (GNU ld) when there is no Delphi evidence (0.4) |
| Clang/LLVM | imports `libc++.dll` or `libunwind.dll` (0.7); linker version 14.0 without a Rich header, as lld-link writes it (0.5, only when the file content is available) |
| Rust | imports the Rust standard library `std-<hash>.dll` (0.8) |
| Swift | imports the Swift runtime `swiftCore.dll` (0.8) |
| Intel C++/Fortran | imports the Intel math libraries `libmmd.dll` or `svml_dispmd.dll` (0.6) |
| Intel Fortran | imports the Intel Fortran runtime `libifcoremd.dll` (0.8) |
| GNU Fortran | imports the GNU Fortran runtime `libgfortran-<N>.dll` (0.8) |
| .NET Native AOT | exports `DotNetRuntimeDebugHeader`, the debugger header of the Native AOT runtime (0.9) |
| Microsoft Visual C++ | a Rich header (0.7, only Microsoft's linker writes one); the Visual Studio release for the linker version when a Rich header is present (0.2); imports of an MSVC runtime: `MSVCR70`-`MSVCR120`, `MSVCP70`-`MSVCP140`, `VCRUNTIME140`, `VCRUNTIME140_1` (0.6, with the Visual Studio version) |
| Go | linker version 3.0 together with other Go evidence (0.4) |

Linker versions are mapped to Visual Studio releases: 5.x Visual C++ 5.0, 6.0
Visual C++ 6.0, 7.0 and 7.10 Visual Studio .NET 2002/2003, 8.0 to 12.0 Visual
Studio 2005 to 2013, 14.0-14.09 2015, 14.1x 2017, 14.2x 2019, 14.30-14.49 2022,
and 14.50 or later "newer than 2022". Managed (.NET) images skip the linker
heuristics.

### .NET metadata

For assemblies with a valid CLR header, the `#Strings` heap (and, UTF-16
encoded, the `#US` heap) is searched for these names:

| Detection | Category | Confidence | Name in the metadata |
|---|---|---|---|
| ConfuserEx | protector | 0.95 | `ConfusedByAttribute` |
| Costura.Fody | bundler | 0.95 | `costura.costura.dll.compressed` |

Also: `Costura` and `AssemblyLoader` in the metadata (Costura.Fody, 0.8) and
the `ConfuserEx v` version string (ConfuserEx, 0.9, with the version).

### Resources and the overlay

| Detection | Evidence |
|---|---|
| py2exe | a resource of type `PYTHONSCRIPT` (0.9), starting with py2exe's header bytes `12 34 56 78` (0.6) |
| AutoHotkey | a resource named `>AUTOHOTKEY SCRIPT<` (0.95) |
| Node.js single executable | a resource named `NODE_SEA_BLOB`, where Node.js injects the application blob (0.9) |
| NSIS, Inno Setup, 7-Zip SFX, WinRAR SFX (a RAR archive), ZIP self-extractor, CAB self-extractor (WiX Burn bootstrapper with a `.wixburn` section), PyInstaller | the overlay type (0.5-0.9; Inno Setup with its version) |
| PyInstaller | a consistent archive cookie at the end of the file (0.9, with the Python version, the Python library name and the archive and table-of-contents sizes) |

Version information that names an installer:

| Detection | Category | Confidence | Version information key |
|---|---|---|---|
| Squirrel installer | installer | 0.3 | `SquirrelAwareVersion` |

The key marks a Squirrel-aware application, which can be an installed app
updated through Squirrel as well as its installer, so the detection is only a
hint and its evidence says so.

The overlay is identified from its first bytes (ZIP, 7-Zip, RAR, CAB, gzip,
bzip2, xz, Inno Setup `zlb\x1a`, CodeView debug information, PDF, PNG,
OLE/MSI, DER/PKCS#7, a PE image, a shebang line followed by a ZIP archive as
script launchers append it), from cookies in its first 64 KiB (NSIS, Inno
Setup, 7-Zip SFX configuration) and from the PyInstaller cookie magic in the
last 4 KiB of the file (the cookie is decoded: archive length, table of
contents offset and length, Python version and library name, checked for
consistency before they are shown); the type is shown in the
report and in the `overlay` finding. The report's Overlay row uses the same
accounting as that finding: bytes that are only the certificate table (as in
every Authenticode-signed file), the COFF symbol table, debug data or
alignment padding are shown as, for example,
`55,112 bytes at 0x1e8000 (the certificate table only; no appended data)`,
and otherwise the size of the appended data is named besides them.

### Content markers and versions

These byte strings are searched in the first 256 MiB of the file (the report
header says so when the file is larger):

| Detection | Category | Confidence | Searched in | Marker |
|---|---|---|---|---|
| UPX | packer | 0.6 | the headers | `UPX!` |
| Go | compiler | 0.9 | the file | `\xff Go buildinf:` |
| Go | compiler | 0.9 | the file | `\xff Go build ID: "` |
| Go | compiler | 0.5 | the file | `runtime.main\x00` |
| Delphi / C++Builder | compiler | 0.5 | the file | `SysInit` |
| GCC (MinGW/Cygwin) | compiler | 0.8 | the file | `GCC: (` |
| GCC (MinGW/Cygwin) | compiler | 0.8 | the file | `Mingw-w64 runtime failure` |
| Rust | compiler | 0.8 | the file | `RUST_BACKTRACE` |
| Rust | compiler | 0.8 | the file | ``called `Option::unwrap()` on a `None` value`` |
| Rust | compiler | 0.8 | the file | ``called `Result::unwrap()` on an `Err` value`` |
| Nim | compiler | 0.8 | the file | `fatal.nim` |
| Nim | compiler | 0.7 | the file | `io.nim\x00` |
| Nim | compiler | 0.6 | the file | `NimMain` |
| Nim | compiler | 0.7 | the file | `.nim.c` |
| Nim | compiler | 0.85 | the file | `SIGSEGV: Illegal storage access. (Attempt to read from nil?)` |
| GHC (Haskell) | compiler | 0.95 | the file | ` [("GHC RTS", "YES")` |
| GHC (Haskell) | compiler | 0.9 | the file | `Use hs_init_with_rtsopts() to enable them.` |
| GHC (Haskell) | compiler | 0.9 | the file | `Link with -rtsopts to enable them.` |
| Zig | compiler | 0.85 | the file | `ZIG_DEBUG_COLOR` (UTF-16) |
| Watcom C/C++ | compiler | 0.7 | the file | `Open Watcom` |
| PyInstaller | bundler | 0.9 | the file | `MEI\x0c\x0b\x0a\x0b\x0e` |
| NSIS | installer | 0.9 | the file | `\xef\xbe\xad\xdeNullsoftInst` |
| Inno Setup | installer | 0.9 | the file | `Inno Setup Setup Data (` |
| Inno Setup | installer | 0.85 | the file | `rDlPtS` |
| 7-Zip SFX | installer | 0.9 | the file | `;!@Install@!UTF-8!` |
| Node.js single executable | bundler | 0.9 | the file | `NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1` (the fuse flipped when a blob is injected) |
| Node.js single executable | bundler | 0.2 | the file | `NODE_SEA_BLOB` (also in every Node.js and Electron build without a blob, so only a hint) |
| pkg (Node.js) | bundler | 0.9 | the file | `pkg/prelude/bootstrap.js` |
| nexe (Node.js) | bundler | 0.9 | the file | `<nexe~~sentinel>` |
| Electron | bundler | 0.6 | the file | `electron.asar` |
| AutoHotkey | bundler | 0.9 | the file | `>AUTOHOTKEY SCRIPT<` (UTF-16) |

Also: `/rustc/` or `\rustc\` followed by a 40-digit lower-case commit hash and
a separator (Rust, 0.8; the evidence names the commit); the Go version from
the build-information header (both the inline form of Go 1.18+ and the
pointer form of older versions); `Chrome/x Electron/y` (Electron, 0.9, with
both versions); the .NET apphost bundle signature (`.NET single-file bundle`
with a bundle header offset, 0.9; `.NET application host` without one, 0.6);
with other GHC evidence, the GHC version stored after `GHC version` in the
runtime information table (0.1); the Inno Setup version after its setup data
header.

## User signatures

Set `pe_triage.signatureFile` to a PEiD-style `userdb.txt` file or to a JSON
file to check your own signatures in addition to the built-in identifiers.
This is the place for packer and protector byte signatures, which are not
built in; use files that you are entitled to use. Matches are detections of
the category `user` (or the category the JSON entry names) whose evidence
names the file. A file that cannot be read is reported in the report header
and the log; triage then runs with the built-in identifiers only. Entries that
cannot be used (for example invalid tokens) are skipped and counted in the
report header.

Text format (`;` starts a comment; `ep_only = true` compares the pattern at
the entry point and at the code reached through up to four simple transfers
from it (`jmp rel32`, `jmp rel8`, `call rel32` into a `pop`, `push imm32;
ret` and `jmp [pointer]`, not through import slots); `ep_only = false`
searches the first MiB of the entry point's section instead of comparing at
the entry point, but checks the pattern at most at the first 256 places where
its longest run of fully fixed bytes occurs, or at the first 256 offsets for
a pattern without a fully fixed byte, so a pattern anchored on a common byte
can miss later matches; `??` matches any byte, `?0` and `A?` one nibble):

```
[My packer 1.0]
signature = EB 08 4D 59 50 41 43 4B ?? ?? ?0
ep_only = true
```

JSON format (`entry` takes a pattern as above, `section` a section name,
`content` a literal string searched in the file; `category` is one of
`packer`, `protector`, `compiler`, `installer`, `bundler`, `tool`, `user`;
`confidence` is 0.05-0.99, default 0.7):

```
{"signatures": [
  {"name": "My protector", "category": "protector", "confidence": 0.8,
   "entry": "EB 08 4D 59 50 41 43 4B", "ep_only": true},
  {"name": "My bundler", "category": "bundler", "content": "MYBUNDLE!"},
  {"name": "Custom section", "section": ".mine"}
]}
```

Files up to 8 MiB and 20,000 signatures are read; a loaded file is cached
until it changes. Every distinct `content` string is searched once (signatures
that share it share the result); one triage searches at most 64 GiB in total
for them, and the number of `content` signatures left unchecked when that
budget is used up is shown in the report header and logged at warn level
(folder triage notes it per file as well).

## Anomaly checks

Each finding has a stable name, a severity and a detail text. The score counts
every check once at its highest severity weight (info 0, low 5, medium 15,
high 30); each further finding of the same check adds a quarter of its weight,
up to half the check's weight again (so four writable and executable sections
add 45, not 120); the sum is capped at 100. It ranks files for review; it is
not a malware verdict. At most 16 findings per check are listed; the rest are
summarised in one line.

### Sections and headers

| Check | Severity | Condition |
|---|---|---|
| `no_sections` | high | the image has no sections |
| `many_sections` | medium | more than 96 sections declared |
| `wx_section` | high, low for a driver's discardable `INIT` section | a section is both writable and executable (older WDK linkers mark a driver's discardable `INIT` section so; the detail says so) |
| `unusual_section_names` | low | sections with blank or unprintable names |
| `duplicate_section_names` | low | several sections share a stored name |
| `section_flags_unusual` | medium | `.rsrc`, `.reloc`, `.idata`, `.edata`, `.pdata`, `.bss` or `.tls` executable, or `.text`/`CODE` writable (writable and executable sections are `wx_section`; `.data` and `.rdata` may hold merged code) |
| `section_beyond_file` | medium | a section's raw data ends beyond the end of the file |
| `executable_without_file_data` | medium | an executable section has a virtual size but no raw data |
| `executable_size_inflated` | low | an executable section's virtual size is more than ten times its raw size |
| `sections_overlap_in_memory` | medium | two sections overlap in memory |
| `sections_share_file_data` | low | two sections' raw data overlap in the file |
| `section_overlaps_headers` | medium | a section starts inside the headers (SizeOfHeaders) |
| `section_gap` | low | unmapped gaps between the headers and the sections or between sections |
| `section_address_unaligned` | medium | a VirtualAddress is not a multiple of SectionAlignment |
| `raw_pointer_unaligned` | low | a PointerToRawData is not a multiple of FileAlignment |
| `size_of_image_too_small` | medium | SizeOfImage ends before the last section |
| `size_of_image_unaligned` | low | SizeOfImage is not a multiple of SectionAlignment |
| `size_of_headers_too_small` | medium | SizeOfHeaders ends before the section table |
| `size_of_headers_unaligned` | low | SizeOfHeaders is not a multiple of FileAlignment |
| `invalid_alignment` | medium | FileAlignment or SectionAlignment not a power of two, SectionAlignment below FileAlignment, or FileAlignment outside 0x200-0x10000 |
| `header_sizes_inconsistent` | low | with a Rich header (Microsoft link.exe): SizeOfCode or SizeOfInitializedData far from the sum of the sections, or BaseOfCode in no code section (not checked for native images such as the kernel) |
| `machine_magic_mismatch` | high | a 64-bit Machine with a PE32 header or a 32-bit Machine with a PE32+ header |
| `optional_header_size_unusual` | medium | SizeOfOptionalHeader larger than standard (a gap before the section table); smaller values are `malformed_structure` |
| `not_executable_image` | medium | IMAGE_FILE_EXECUTABLE_IMAGE is clear |
| `unusual_image_base` | medium | ImageBase 0, not 64 KiB aligned, or in kernel space for an image that is not a driver or boot application |
| `pe_header_misplaced` | medium | e_lfanew inside the DOS header or after the start of the section data |
| `dos_stub_missing` | low | the PE header directly follows the DOS header |
| `e_lfanew_unaligned` | low | e_lfanew is not a multiple of 4 |
| `unusual_directory_count` | low | NumberOfRvaAndSizes is not 16 |
| `malformed_structure` | low | a structural problem found while parsing, for example a section table or import table cut off by the end of the file (up to 10, then a summary) |
| `parser_limit_reached` | info | a limit of PE Triage was reached (more than 8192 imported functions, 4096 import or delay-import descriptors, or 4096 resources or 16384 resource directory entries; or the media structure checks of one file used their work budget, so the remaining high-entropy resources stay `high_entropy_resource`): the affected count is a lower bound ("at least N"); this is not damage to the file |

### Data directories, imports and exports

| Check | Severity | Condition |
|---|---|---|
| `directory_outside_image` | medium | a directory ends beyond SizeOfImage |
| `directory_not_in_file` | medium | no file data backs a directory |
| `directory_size_mismatch` | low | a directory with an RVA but size 0, or a size but RVA 0 |
| `directory_in_headers` | low | a directory other than the bound imports lies in the headers |
| `directories_overlap` | low | two directories overlap (the IAT and bound imports excepted) |
| `reserved_directory_used` | low, medium for #15 | the architecture or reserved directory, or the global-pointer directory on x86/x64/ARM64, is set |
| `imports_in_packer_section` | medium if writable, low otherwise (also for a driver's discardable `INIT` section) | the import directory or IAT lies in an executable section that is writable or not named like a code section (`.text`, `CODE`, driver `INIT` and `PAGE` sections are expected) |
| `few_imports_high_entropy` | high | fewer than 10 imported functions (delay-loaded ones included) and a high-entropy section other than the resources (not for .NET) |
| `no_imports` | medium, low for DLLs | code but no imported or delay-loaded functions (not for .NET, resource-only images, or boot and EFI applications) |
| `dynamic_import_resolution` | low | imports (or delay-loads) LoadLibrary* and GetProcAddress with fewer than 20 functions in total |
| `dll_without_exports` | low | a DLL (not .NET, not resource-only) exports nothing |
| `export_outside_image` | medium | exports point into the headers or outside every section |
| `export_outside_code` | low | none of the exports lies in an executable section |
| `proxy_dll` | low | all exports are forwarded (as in proxy DLLs used for DLL hijacking) |
| `forwarded_exports` | info | some exports are forwarded |
| `export_name_mismatch` | info | the export directory names another DLL than the file |
| `export_table_malformed` | medium | NumberOfFunctions above 65536, more names than functions, or unreadable tables (reaching the export limit alone is `parser_limit_reached`) |

### Entry point, TLS, checksum and timestamps

| Check | Severity | Condition |
|---|---|---|
| `entry_point_zero` | medium | entry point 0 in an executable (not a DLL, not .NET) |
| `entry_outside_image` | high | entry point beyond SizeOfImage |
| `entry_in_headers` | high | entry point inside the headers |
| `entry_outside_sections` | high | entry point in no section |
| `entry_outside_code` | high | entry point in a section that is neither executable nor marked as code |
| `entry_in_writable_section` | medium | entry point in a writable section |
| `entry_in_last_section` | low | entry point in the last of several sections |
| `entry_not_in_file` | high | no file data backs the entry point |
| `entry_jumps_to_other_section` | medium | the entry point's jump chain ends in another section |
| `tls_unreadable` | medium | the TLS directory is not backed by file data |
| `tls_directory_invalid` | medium | StartAddressOfRawData after EndAddressOfRawData, raw-data or index addresses outside the image, or AddressOfIndex in a read-only section |
| `tls_callbacks` | low | TLS callbacks are present (they run before the entry point) |
| `tls_callback_outside_image` | high | a TLS callback points outside the image |
| `tls_callback_not_code` | high | a TLS callback lies in a non-executable section or in no section |
| `tls_callback_is_entry` | low | a TLS callback is the entry point |
| `tls_callbacks_writable` | low, info in `.CRT`, `.tls` or `.data` | the callback array lies in a writable section |
| `tls_callbacks_incomplete` | low | the callback array cannot be read to its end |
| `checksum_mismatch` | low, medium for drivers | the stored checksum is not 0 and differs from the computed one |
| `checksum_missing_driver` | medium | a driver's checksum is 0 |
| `reproducible_build` | info | a debug directory REPRO entry marks the timestamp as a hash (the other timestamp checks are skipped, and the report's Timestamp row shows `0x... (reproducible build: content hash, not a date)` instead of a date) |
| `timestamp_zero` | low | the COFF timestamp is 0 |
| `timestamp_max` | medium | the COFF timestamp is 0xFFFFFFFF |
| `timestamp_future` | medium | the COFF timestamp lies more than a day after the triage time |
| `timestamp_before_1993` | low | the COFF timestamp predates the PE format |
| `timestamp_predates_toolchain` | medium | with a Rich header (Microsoft's linker): the COFF timestamp is more than 120 days older than the release of the linker version in the optional header |
| `timestamp_mismatch` | low | a debug directory entry has a different non-zero timestamp than the COFF header |
| `export_timestamp_mismatch` | low | the export directory timestamp differs from the COFF timestamp by more than a day |
| `resource_timestamp_mismatch` | low | a plausible resource directory timestamp differs from the COFF timestamp by more than a day |

### Rich header, .NET, resources, overlay and signature

| Check | Severity | Condition |
|---|---|---|
| `rich_checksum_invalid` | medium | the Rich header key does not match its checksum |
| `rich_padding_invalid` | medium | the three DWORDs after `DanS` do not decode to zero |
| `rich_linker_mismatch` | medium | a Rich header (written only by Microsoft's linker) together with linker version 2.x or 3.x, as GNU ld and the Go linker write them |
| `rich_header_stripped` | low | no Rich header although the linker version (6-14, not lld's 14.0) and Visual C++ runtime imports point to link.exe |
| `clr_header_invalid` | high | the COM descriptor directory is set but the CLR header is invalid (cb below 72, no metadata, no `BSJB`, no table stream); the native checks run as usual |
| `mscoree_import_without_clr` | medium | the image imports `mscoree.dll!_CorExeMain` or `_CorDllMain` but has no valid CLR header (no COM descriptor directory, or an invalid header): the import does not make it an assembly, so it is not counted as .NET evidence |
| `clr_metadata_unusual` | medium | duplicate, non-standard or extra metadata streams, `#~` together with `#-`, streams beyond the metadata |
| `clr_native_entry_point` | info | NATIVE_ENTRYPOINT is set |
| `high_entropy_section` | medium if executable, low otherwise | section entropy at or above `pe_triage.entropyThreshold` |
| `high_entropy_resource` | low | RCDATA or custom resources of at least 4 KiB with high entropy (one finding listing them), other than images, audio, fonts and binary MOF data of a recognised format |
| `compressed_media_resource` | info | such resources that start with the magic number of a compressed media format (PNG, JPEG, GIF, WebP, WAVE, AVI, Ogg, MP3 with an ID3 tag, WOFF, WOFF2, binary MOF) and whose structure agrees with the whole resource (PNG: IHDR first and IEND last; JPEG: ends with EOI; GIF: its blocks lead to the trailer; RIFF, WOFF, WOFF2 and binary MOF: the length field matches the resource size; Ogg: a valid first page CRC; ID3: an MPEG frame after the tag); data that only starts with such a magic stays `high_entropy_resource`. Resources that share their bytes are checked once. Their entropy is the format's own compression; the report's Note column names the format |
| `embedded_pe_in_resource` | high | a resource holds a PE image |
| `resource_loop` | high | the resource tree contains a loop |
| `resource_tree_malformed` | medium | resource directories or data that are not backed by file data or too deep (reaching the resource limit alone is `parser_limit_reached`) |
| `original_filename_mismatch` | info | the version information's OriginalFilename differs from the file name (not for hash-named files) |
| `manifest_requires_admin` | info | the manifest requests `requireAdministrator` or `highestAvailable` |
| `overlay` | low, medium when at least 4 KiB with high entropy | data after the image other than the certificate table, the COFF symbol table and debug data; the detail names the overlay type |
| `overlay_contains_pe` | high | the overlay contains a PE image |
| `certificate_outside_file` | low | the certificate table extends beyond the file |
| `certificate_malformed` | medium | an entry with a bad length, revision or type, a table not 8-byte aligned, or no PKCS#7 entry |
| `certificate_padding_data` | medium | data after the PKCS#7 blob inside an entry, or after the last entry inside the directory (CVE-2013-3900 style) |
| `certificate_not_at_end` | low | data follows the certificate table |
| `certificate_in_section` | medium | the certificate table lies in a section or the headers |
| `multiple_certificates` | low | more than one certificate entry |

### Mitigations, relocations and load configuration

| Check | Severity | Condition |
|---|---|---|
| `aslr_without_relocations` | medium for DLLs, low otherwise | DYNAMIC_BASE is set but there are no base relocations or IMAGE_FILE_RELOCS_STRIPPED is set |
| `dll_without_relocations` | low | a DLL without base relocations |
| `mitigations_disabled` | low | with a Rich header and linker 10 or later: DYNAMIC_BASE or NX_COMPAT not set (not for drivers, .NET, or boot and EFI applications) |
| `force_integrity_unsigned` | info | FORCE_INTEGRITY is set but there is no embedded signature (a catalog signature must cover the file) |
| `guard_cf_inconsistent` | low | GUARD_CF is set but the load configuration's GuardFlags do not mark the image as instrumented |
| `no_seh_with_handlers` | low | x86: NO_SEH is set but the load configuration lists SafeSEH handlers |
| `load_config_invalid` | medium | the load configuration is not backed by file data, its Size is below 8, or it is cut off |
| `load_config_size_mismatch` | low | the directory size differs from the structure's Size (Windows XP's 0x40 and 0x70 excepted) |
| `security_cookie_outside_image` | low | the SecurityCookie address lies outside the image |

## Rich header, imphash, checksum and TLS

- **Rich header**: located through the `Rich` marker before the PE header and
  decoded back to the `DanS` start, as described in Daniel Pistelli's public
  article "Microsoft's Rich Signature (undocumented)". Each entry is shown
  with its product id, build number and count. Product ids are not named:
  Microsoft publishes no table of them, so no such table is bundled. The key
  is checked against the checksum link.exe computes over the DOS header and
  stub (without `e_lfanew`) and the entries, and the padding after `DanS` is
  checked. The Rich header hash is the MD5 of the decoded header, the value
  pefile's `get_rich_header_hash()` returns.
- **Imphash**: the MD5 of `dll.function` strings joined by commas, in import
  order, as pefile's `get_imphash()` computes it (the definition is
  Mandiant's, 2014): names lower-cased, `.dll`, `.ocx` and `.sys` removed,
  imports by ordinal named through pefile's tables for `oleaut32.dll`,
  `ws2_32.dll` and `wsock32.dll` and as `ord<N>` otherwise, and the same names
  skipped. Delay-load imports are not part of it, as in pefile. When the
  import table exceeds the parser limits, the Imphash row marks the value as
  incomplete (it covers only the imports read).
- **Checksum**: the algorithm of imagehlp's `CheckSumMappedFile`.
- **TLS callbacks**: read from the TLS directory's zero-terminated callback
  array (at most 256). Arrays that are filled in at run time are not visible in
  the file.
- **Entropy**: section entropy uses the file data the loader maps (raw
  pointers rounded down to 512 bytes, as in pefile); every byte of the file is
  counted once even with many sections, and the whole-file entropy is
  reported too.
- Also reported: the PDB path from a CodeView (`RSDS` or `NB10`) debug record,
  the decoded file and DLL characteristics, delay imports, exports, the
  version information, the manifest's execution level, the 64 largest
  resources with their entropy, the certificate entries and the overlay type.

## Stored data and export

The report is stored as versioned JSON in the database metadata under the key
`pe_triage.state`, together with the addresses that got a comment, function,
name or tag. **Export report as JSON...** writes the report itself
(`"format": "pe-triage-report"`, `"schema": 2`) with sorted keys, including
the triage time, PE Triage version, entropy threshold and user signature
file. **Export report as Markdown...** writes the report as shown in the
report tab. Stored and exported documents are read back with strict checks;
documents of schema 1 (PE Triage 1.0) are still read, and a corrupt or newer
document is reported with the reason. Fields added later (such as
`reproducible_build`, `overlay_unexplained`, `overlay_explained` and
`user_content_unchecked`) are
optional when reading; for reports stored before them the reproducible-build
flag is taken from the `reproducible_build` finding and the overlay is shown
without the breakdown. Reports stored by earlier versions keep the detections
they were made with until the file is triaged again.

**Export folder triage...** writes the folder summary as CSV (columns
`score`, `file`, `status`, `detections`, `anomalies`, `file_size`, `md5`,
`sha1`, `sha256`, `imphash`; skipped files have an empty score and the reason
in `status`), as JSON (`"format": "pe-triage-batch"`, `"schema": 1`, with the
folder, triage time, PE Triage version, user signature status, whether the
run was cancelled or stopped, the files, the skipped files, `not_examined`
(at least how many further files the file limit left out) and `not_pe` (files
without an MZ header)) or as the Markdown table of the report tab. In CSV,
the skipped row of the first file beyond the limit names the further count.
When a limit left a file's triage incomplete (user content signatures left
unchecked, content markers searched in part, an incomplete imphash), the
summary line counts such files, the CSV `status` cell follows `ok` with the
notes, each JSON file entry has `user_content_unchecked`, `imports_truncated`
and `notes`, the Markdown table is followed by the notes, and the notes are
logged at warn level.

## Robustness and security

- No network access, no telemetry, no `eval`/`exec`, no subprocesses. Files are
  written only by the export commands, to the path you choose, and read only
  from the file behind the view, the folder you choose and the signature file
  you configure. No file is ever deleted.
- The parsers use a bounds-checked reader and hard limits: 2048 sections, 4096
  import and delay-import descriptors, 8192 imported functions, 65536 exports,
  4096 resources (three levels, loop detection), 512-byte names, 64 debug
  entries, 256 TLS callbacks, 32 metadata streams, 16 certificate entries, four
  entry-point jumps, a 64 KiB window for the Rich header, 16 MiB for stored
  JSON and 8 MiB for signature files. Malformed input raises one error type,
  never a crash; a damaged table is skipped and reported.
- Names taken from the file are escaped in the Markdown report, so a crafted
  section, resource, version or file name cannot inject markup or links.

## Limitations

- No packer or protector byte signatures are built in. Identifying packers and
  protectors by their stub code is the work of dedicated signature collections
  and tools (see [Prior art](#prior-art)); this plugin does not copy or
  redistribute such signatures. Without a user signature file, packed files
  are recognised only by the anomalies packing causes (high entropy, few
  imports, writable and executable sections, an entry point outside the code
  section) and UPX by its section names and `UPX!` magic. Other packers and
  protectors (and UPX whose section names and `UPX!` magic were both
  changed) are not named unless a user signature matches.
- For the same reason, several identifications of earlier versions were
  removed: entry-point and start-up code signatures (packers, protectors, the
  Microsoft, Borland, Tiny C, Digital Mars, Free Pascal, PureBasic and other
  compilers' start-up routines), stub version ranges, the PECompact, MPRESS,
  ASPack and Themida/WinLicense version heuristics, proprietary .NET
  protector names, installer product strings, and the Visual Basic project
  header, Obsidium, Obfuscar, Crypto Obfuscator and Eazfuscator.NET checks.
  They came from third-party signature collections or vendor code, or could
  not be traced to a public primary source.
- UPX's pack header is not decoded or checked. Earlier versions did both
  (and reported the `upx_modified` anomaly); PE Anomaly Triage now stays a
  general triage tool that recognises UPX by its section names and `UPX!`
  magic, and leaves reading and validating the pack header and unpacking
  the file to the separate
  [UPX Unpacker](https://github.com/y637F9QQ2x/upx-unpacker) plugin.
- Rich header product ids are shown as numbers: Microsoft publishes no table
  of their names, so none is bundled; the Rich header therefore no longer
  names the exact MSVC toolset, and its linker entry is not compared with the
  optional header. Binary Ninja's Triage Summary view shows its own names for
  these entries ("Compiler(s) Used").
- Compiler detection covers the toolchains listed above. Several are found
  only by strings their run-time libraries carry, so a stripped or unusual
  build can be missed: Nim (run-time file names and messages, `NimMain`;
  `.nim.c` names appear only with debug information), GHC/Haskell (the RTS
  information table and RTS option messages; programs that replace the RTS
  are missed). Swift, Intel C++/Fortran and GNU Fortran are recognised only by
  the run-time DLLs they import, so statically linked programs are missed.
  Other compilers (for example Tiny C, Digital Mars, Free Pascal, Pelles C,
  Kotlin/Native and Ada/GNAT) are not detected, apart from the linker they
  used.
- Versions: only the tools listed under "with the version" above report one.
- PyInstaller's cookie is decoded (the Python version and library name and the
  archive sizes); the archive itself is not unpacked or listed.
- The Authenticode certificate is parsed structurally, not verified.
- The imphash matches pefile for well-formed import tables (checked on 2,200
  Windows and toolchain binaries during development). pefile discards some
  malformed tables that are read here, so values for such files can differ.
- Overlay offsets follow pefile: a section whose raw data would run past the
  end of the file does not count, so its data in the file is reported as
  overlay (and the section as `section_beyond_file`).
- The file is read into memory; files above `pe_triage.maxFileSizeMiB` are
  refused.
- The test suite exercises the Binary Ninja glue against a stub of the API and
  checks it against the API sources of a local installation; it does not run
  inside a live Binary Ninja session.

## Prior art

PE triage, packer and compiler identification and anomaly scoring are long
established, and this plugin owes its ideas to the people who built and
shared the tools below. We are grateful to them.

- Binary Ninja itself (Vector 35 Inc.): its built-in
  [Triage Summary](https://docs.binary.ninja/guide/index.html#triage-summary)
  view gives a quick overview of a file: an entropy map and the average
  entropy, the file size, MD5, SHA-1 and SHA-256, the PE header fields (among
  them the stored checksum, the timestamp, the linker version and the
  characteristics), the Rich header entries named by build number with their
  object counts ("Compiler(s) Used"), the version information, and the
  libraries, imports, exports, entry functions, sections, resources and
  strings. `File > Open for Triage...` opens one or more selected files in
  that view with faster default analysis options. Its PE loader decodes the
  Rich header and creates functions named `_TLS_Entry_<n>` at the TLS
  callbacks that are backed by file data. The source of both is public in
  [binaryninja-api](https://github.com/Vector35/binaryninja-api) (the triage
  view under the repository's MIT License, the PE loader in `view/pe` under
  Apache-2.0).
- [capa explorer](https://github.com/xusheng6/capa-explorer-binja) by
  xusheng6, Apache-2.0: runs [capa](https://github.com/mandiant/capa), the
  FLARE team's capability detector (Mandiant, Apache-2.0), on the open
  binary in Binary Ninja and shows the features behind each match; capa's
  rules include ones that identify compilers, packers and installers.
- [Hyara](https://github.com/hyuunnn/Hyara) by Hyun Yi (hyuunnn), MIT
  License: a YARA rule maker for Binary Ninja, IDA Pro, Cutter and Ghidra
  that can add the file's imphash and Rich header hash, computed with
  pefile, to a rule.
- [Obfuscation Detection](https://github.com/mrphrazer/obfuscation_detection)
  by Tim Blazytko (mrphrazer), GPL-2.0: Binary Ninja heuristics that find
  obfuscated code and other interesting code constructs, with a utility that
  computes the entropy of every section.
- [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) by hors
  (horsicq), MIT License: a mature, actively maintained detector of packers,
  protectors, compilers and installers, with a large, carefully curated
  signature database.
- [PEiD](https://www.aldeid.com/wiki/PEiD) by snaker, Qwerton and Jibz
  (closed-source freeware, discontinued): the classic packer identifier; its
  `userdb.txt` text format is the one this plugin reads for user signatures.
- [pefile](https://github.com/erocarrera/pefile) by Ero Carrera, MIT License:
  the reference PE parser in Python; the imphash, Rich header hash and
  checksum here are made to match it, and its ordinal tables are included
  under its MIT License.
- [pestudio](https://www.winitor.com/) by Marc Ochsenmeier (Winitor),
  proprietary with a free edition: a thorough first-look assessment of
  suspicious PE properties.
- [Manalyze](https://github.com/JusticeRage/Manalyze) by Ivan Kwiatkowski
  (JusticeRage), GPL-3.0: a static PE analyser whose plugins identify the
  compiler, detect packers structurally and apply PEiD and ClamAV
  signatures.
- [Exeinfo PE](https://github.com/ExeinfoASL/ASL) by A.S.L, freeware: a
  long-standing detector of packers, protectors, compilers and .NET
  obfuscators.
- The imphash was defined by Mandiant (2014), and Daniel Pistelli's article
  "Microsoft's Rich Signature (undocumented)" (NTCore) describes the Rich
  header.

PE Anomaly Triage is a modest, partial helper that works alongside Binary
Ninja's own Triage Summary. Compared with that view, it adds an anomaly score
from more than 100 named structural and statistical checks; compiler,
run-time, installer and bundler identification with the evidence that matched;
the imphash and the Rich header hash (both as pefile computes them) and a
check of the Rich header's checksum and padding; the PE checksum recomputed
and compared with the stored one; section, resource and overlay entropy
against a configurable threshold, and the overlay type; optional PEiD-style
user signatures; comments and tags in the binary view (TLS callbacks keep any
function and name they already have, such as the loader's `_TLS_Entry_<n>`,
and get a function or the name `tls_callback_N` only where one is missing);
the report stored in the database and exported as JSON or Markdown; and folder
triage, which ranks the PE files in a folder and its subfolders by anomaly
score without opening them in Binary Ninja and exports the table as CSV, JSON
or Markdown. For identifying packers and protectors, the dedicated detectors
above, such as Detect It Easy and Exeinfo PE, remain far more complete, and we
recommend them. No code from these projects is used (from Binary Ninja, the
plugin uses only its public Python API); this implementation follows the
public Microsoft PE/COFF and ECMA-335 documentation, and the only material
taken from these projects is pefile's ordinal tables and the character rules
of its imphash (MIT, with their notice), so that the hashes match. PE Anomaly
Triage is not affiliated with or endorsed by any of these projects or their
authors.

## Development

The core in `pe_triage/core/` uses only the Python standard library. The
tests replace Binary Ninja with a stub of its Python API
(`tests/fake_binaryninja`), so no license is needed. Run what CI runs, from
the repository root; core line and branch coverage must stay at 90 % or more
(`fail_under` in `pyproject.toml`):

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

pefile serves as a reference implementation when it is installed. The suite
covers known-answer vectors, synthetic PE32 and PE32+ images from a test-only
builder (every fixture is synthetic; no real program's bytes are included),
every built-in identifier and anomaly check, seeded fuzzing
(`random.Random(42)`) of every parser, JSON round trips, the Binary Ninja glue
and static rules (standard-library-only core, forbidden calls, Python 3.10
syntax, `plugin.json`, the provenance record).

Opt-in tests, skipped by default:

| Variable | Effect |
|---|---|
| `PE_TRIAGE_REAL_BINARIES=1` | `tests/test_core_realfiles.py` cross-checks with pefile on Windows system files and the running Python interpreter (skipped without pefile or the files). |
| `PE_TRIAGE_PERF=1` | Adds the wall-clock budget checks to the tests that run large or crafted inputs (`tests/test_core_certificate.py`, `tests/test_core_resources.py`); without it they run the same work and functional checks but compare no times. |
| `BN_INSTALL_DIR=<folder>` | `tests/test_api_conformance.py` checks every API name, signature and enum value the plugin and the stub use against the Python API sources of that Binary Ninja installation (the usual install folders are also tried; skipped when none is found). |

## Repository layout

`__init__.py` is the entry point Binary Ninja loads and `plugin.json` the
extension manifest. `pe_triage/plugin.py` holds the settings, commands and
background tasks, `pe_triage/bn_adapter.py` the Binary Ninja glue (reading,
annotating, tags, stored state), and `pe_triage/core/` the
standard-library-only logic: the PE parser and its directories
(`pe_parser.py`, `exports.py`, `resources.py`, `clr.py`, `loadconfig.py`,
`certificate.py`, `tls.py`, `rich_header.py`), the entry-point jump chain
(`entry.py`), overlay types (`overlay.py`), detection (`signatures.py` with the
identifiers in `sigdata.py`, `patterns.py`, `userdb.py`, `toolsets.py`),
`imphash.py`, `ordinals.py` (generated from pefile by
`tools/gen_ordinals.py`), `anomalies.py`, `entropy.py`, `checksum.py`, the
report (`report.py`, `render.py`, `batch.py`, `serialize.py`, `annotate.py`)
and helpers (`reader.py`, `errors.py`, `timefmt.py`).
`pe_triage/core/PROVENANCE.md` records the source of every built-in
identifier and of the bundled data. `tests/` holds the pytest suite, the PE
builder and the Binary Ninja stub.

## License

The ordinal tables in `pe_triage/core/ordinals.py` are copied from pefile
2024.8.26 by Ero Carrera under the MIT License (the notice is included in that
file; origin and generator: `pe_triage/core/PROVENANCE.md`). The imphash
definition is Mandiant's (2014). The built-in identifiers are names and magic
numbers from the public sources listed in `pe_triage/core/PROVENANCE.md`; no
code of the detected tools, no packer or malware code and no third-party
signature database is included. PE Anomaly Triage is not affiliated with
Vector 35, Microsoft or the authors of the detected tools. Binary Ninja is a
trademark of Vector 35 Inc.; Windows and Visual Studio are trademarks of
Microsoft Corporation.

MIT, see [LICENSE](LICENSE).
