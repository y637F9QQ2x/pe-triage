# PE Anomaly Triage

First-look triage of Windows PE files in Binary Ninja: packer, protector,
compiler, installer and bundler detection, the decoded Rich header, imphash,
TLS callbacks, resources, the overlay, the signature table and an anomaly
score, from one command.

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
- [Tests](#tests)
- [Repository layout](#repository-layout)
- [Credits and license](#credits-and-license)

## Features

**Triage file** reads the file behind the open view and reports:

- packers, protectors, compilers, installers and bundlers, each with the
  evidence that matched: entry-point stubs (also behind up to four jumps from
  the entry point), section names, imports and delay-load imports, the Rich
  header (the exact MSVC toolset), .NET metadata (protector attributes,
  mixed-mode flags), resources (version information, script resources), the
  overlay type, the DOS header of the linker and marker strings, with the
  version where the file carries one (Go, UPX, MPRESS, PECompact's build,
  Inno Setup, Free Pascal, Electron, ConfuserEx, GHC, Intel C++, Digital
  Mars, PyInstaller's Python version, the rustc commit) and otherwise the
  release range of the matched stub variant (ASPack, Themida/WinLicense);
- optional user signatures (PEiD `userdb.txt` or JSON);
- the decoded Rich header with tool names, Visual Studio releases and a check
  of its checksum and padding;
- the import hash (imphash), computed the same way as pefile;
- TLS callbacks, which it also turns into named functions;
- more than 100 structural and statistical anomaly checks, combined into a
  0-100 score;
- section, resource, overlay and whole-file entropy, the overlay type, the
  version information, the manifest's execution level, exports, the
  certificate table, the PE checksum and the PDB path.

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
| Triage file | Reads the file behind the view (the raw parent of a PE view), runs all checks as a cancellable background task, annotates the view, stores the report and opens it in a report tab. Errors are shown in a message box and logged with the full traceback. |
| Show stored report | Opens the report stored by the last run (headless: logs it as text). If the stored report cannot be read, the message says why. |
| Export report as JSON... | Writes the stored report to a JSON file (written to a temporary file first, then renamed). |
| Export report as Markdown... | Writes the stored report as a Markdown document. |
| Clear annotations... | Asks first, then removes the PE Triage comment lines, tags and the stored report. Comments and tags can be restored with Undo; the stored report only by triaging again. Functions and names created for TLS callbacks are kept. |
| Triage folder... | Asks for a folder and triages every PE file in it and its subfolders (at most 5000 files) without opening them; shows a table sorted by anomaly score. Nothing is written to any database or file. A file whose triage fails (for example with `MemoryError`) is listed as skipped with the reason and the run goes on; an error that stops the run is shown in a message box, and the files triaged until then are still listed (also after a cancel). |
| Export folder triage... | Writes the table of the last folder triage of this session to a file: CSV (one row per file, all detections and anomalies; cells that a spreadsheet would read as a formula are prefixed with `'`), JSON (`"format": "pe-triage-batch"`) or Markdown, chosen by the extension of the file name (CSV without one). Enabled once a folder has been triaged; the table is kept until Binary Ninja exits. |

In a PE view, **Triage file** also (as configured in the settings):

- writes a comment with the summary at the entry point, for example
  `[PE Triage] entry point; anomaly score 65/100; packer: UPX (0.99); protector: Themida/WinLicense (possible, 0.40); compiler: Microsoft Visual C++`
  (detections below 0.50 are marked "possible"; every category gets its own
  label);
- writes a comment at the code the entry point jumps to;
- for every TLS callback, creates a function if there is none, names it
  `tls_callback_N` (N counted from 0, as in the report) if the address has no
  symbol, and adds the comment `TLS callback N (N+1 of M), runs before the
  entry point`;
- adds `PE Triage` tags (listed in the Tags sidebar) at the entry point, its
  jump target, the TLS callbacks, high-entropy sections and resources that
  hold a PE image or a high-entropy payload.

Existing comment text, functions and symbols are never replaced; only lines
starting with `[PE Triage]` and tags of the `PE Triage` type are added or
replaced. A new run replaces the comments and tags of the previous run: its
`[PE Triage]` lines and tags at addresses the new run does not annotate (for
example a section that no longer counts as high-entropy at a higher
threshold, or everything when comments or tags are now disabled) are removed,
so the view always matches the stored report. Functions and names created for
TLS callbacks are kept. All changes of one run form one undo step. Addresses follow a
rebased view, also in the report tab. The log line of each run lists how many
comments, functions, names and tags were added, and the report tab lists their
addresses under "Annotations applied". Other views (for example a Raw view of a
PE file) get the report but no annotations. A file that is not a PE image gets
a report with the reason and its hashes.

The report header names the triage time, the PE Triage version, the entropy
threshold and the user signature file that were used, so a stored report shows
whether it is still current.

## Settings

Settings are under `Settings > PE Triage` and are stored per user (not per
project or per database).

| Setting | Default | Meaning |
|---|---|---|
| `pe_triage.addComments` | true | Comment the entry point, the code it jumps to and every TLS callback. |
| `pe_triage.addTags` | true | Add `PE Triage` tags at the entry point, its jump target, TLS callbacks, high-entropy sections and suspicious resources. |
| `pe_triage.defineTlsCallbacks` | true | Create functions at TLS callbacks that have none, and name them `tls_callback_N` when they have no symbol. |
| `pe_triage.entropyThreshold` | 7.2 | Entropy in bits per byte (0-8) from which a section, resource or the overlay counts as compressed or encrypted. |
| `pe_triage.maxFileSizeMiB` | 256 | Files larger than this many MiB (1-4096) are not triaged; the message names the file size and this setting. |
| `pe_triage.signatureFile` | empty | Optional PEiD `userdb.txt` or JSON signature file checked in addition to the built-in signatures (see [User signatures](#user-signatures)). The setting has a button that opens a file dialog. When the file cannot be loaded, **Triage file** and **Triage folder...** show a warning with the reason (and run with the built-in signatures). |
| `pe_triage.runOnOpen` | false | Triage PE views automatically when their initial analysis completes, unless a report is already stored. Such runs apply the annotations enabled above and store the report, so the database is modified and Binary Ninja asks to save it. A summary is logged; no report tab or message box opens (problems are logged). |

## What is detected

Every detection has a name, a category (`packer`, `protector`, `compiler`,
`installer`, `bundler`, `tool` or `user`), a confidence and the list of
evidence that matched. Evidence for the same name is combined as
`1 - prod(1 - c)`, rounded to two decimals and capped at 0.99. The confidences
are fixed weights chosen for ranking, not measured probabilities; the report
says so under the table, and values below 0.50 are labelled "possible".

### Entry-point byte signatures

The bytes at the entry point are compared with these published stub
prologues (`??` matches any byte, `?0` and `A?` one nibble). Each signature
applies to the machine it was written for. When the file content is
available, the code that the entry point reaches through up to four simple
transfers (`jmp rel32`, `jmp rel8`, `call rel32` into a `pop`, `push imm32;
ret` and `jmp [pointer]`, not through import slots) is compared too, and up to
16 leading NOP bytes are skipped; the first place where a known stub matches
wins, and per name only the most specific pattern counts. The evidence names
the jumps that led to the stub. ASPack, PECompact 1.x and Themida/WinLicense
write no version string of their own, so the Version column gives the
release range of the stub variant (as identified by Detect It Easy), and the
evidence names it.

| Detection | Category | Machine | Confidence | Bytes at the entry point | Stub | Version |
|---|---|---|---|---|---|---|
| UPX | packer | x86 | 0.9 | `60 BE ?? ?? ?? ?? 8D BE` | UPX x86 stub (pushad; mov esi, imm32; lea edi, [esi+disp32]) | - |
| UPX | packer | x86 | 0.9 | `80 7C 24 08 01 0F 85 ?? ?? ?? ?? 60 BE ?? ?? ?? ?? 8D BE` | UPX x86 DLL stub (cmp byte [esp+8], 1; jnz; pushad; mov esi; lea edi) | - |
| UPX | packer | x64 | 0.85 | `53 56 57 55 48 8D 35 ?? ?? ?? ?? 48 8D BE ?? ?? ?? ??` | UPX x64 stub (push rbx, rsi, rdi, rbp; lea rsi, [rip+disp32]; lea rdi, [rsi+disp32]) | - |
| UPX | packer | x64 | 0.8 | `80 FA 01 0F 85 ?? ?? ?? ?? 53 56 57 55 48 8D 35` | UPX x64 DLL stub (cmp dl, 1; jnz; push rbx, rsi, rdi, rbp; lea rsi) | - |
| ASPack | packer | x86 | 0.9 | `60 E8 03 00 00 00 E9 EB 04 5D 45 55 C3 E8 01` | ASPack 2.1x entry stub (ASProtect SKE 2.x DLLs use the same stub) | 2.12-2.42 |
| ASPack | packer | x86 | 0.85 | `60 E8 02 00 00 00 EB 09 5D 55 81 ED` | ASPack 2.11b/c entry stub | 2.11b-2.11d |
| ASPack | packer | x86 | 0.85 | `60 E8 02 00 00 00 CD 20 E8 00 00 00 00 5E 2B C9 58 74 02` | ASPack 2.11d entry stub | 2.11d |
| ASPack | packer | x86 | 0.85 | `60 E8 70 05 00 00 EB 4C` | ASPack 2.000 entry stub | 2.000 |
| ASPack | packer | x86 | 0.85 | `60 E8 72 05 00 00 EB` | ASPack 2.001 entry stub | 2.001-2.1 |
| ASPack | packer | x86 | 0.75 | `60 E8 00 00 00 00 5D 81 ED ?? ?? ?? ?? B8 ?? ?? ?? ?? 03 C5 2B 85` | ASPack 1.0x entry stub | 1.00b-1.07b |
| MPRESS | packer | x86 | 0.85 | `60 E8 00 00 00 00 58 05 ?? ?? ?? ?? 8B 30 03 F0 2B C0 8B FE 66 AD C1 E0 0C` | MPRESS x86 entry stub | - |
| MPRESS | packer | x64 | 0.8 | `57 56 53 51 52 41 50 48 8D 05 ?? ?? ?? ?? 48 8B 30 48 03 F0` | MPRESS x64 entry stub | - |
| PECompact | packer | x86 | 0.9 | `B8 ?? ?? ?? ?? 50 64 FF 35 00 00 00 00 64 89 25 00 00 00 00 33 C0 89 08 50 45 43 6F 6D 70 61 63 74 32` | PECompact 2.x/3.x entry stub (SEH frame followed by the string 'PECompact2') | 3.02.2 or 3.03.21 beta |
| PECompact | packer | x86 | 0.9 | `B8 ?? ?? ?? ?? 50 64 FF 35 00 00 00 00 64 89 25 00 00 00 00 33 C0 89 08 50 45 43 32 00` | PECompact 2.x slim-loader stub (SEH frame followed by 'PEC2') | 2.x |
| PECompact | packer | x86 | 0.85 | `EB 06 68 ?? ?? ?? ?? C3 9C 60 E8 02 ?? ?? ?? 33 C0 8B C4 83 C0 04 93 8B E3 8B 5B FC 81 EB` | PECompact 1.68-1.84 entry stub (jmp; push imm32; ret; pushfd; pushad) | 1.68-1.84 |
| FSG | packer | x86 | 0.9 | `87 25 ?? ?? ?? ?? 61 94 55 A4 B6 80 FF 13` | FSG 2.0 entry stub | - |
| FSG | packer | x86 | 0.9 | `BE ?? ?? ?? ?? AD 93 AD 97 AD 56 96 B2 80 A4 B6 80 FF 13 73` | FSG 1.3x entry stub | - |
| FSG | packer | x86 | 0.85 | `BB ?? ?? ?? ?? BF ?? ?? ?? ?? BE ?? ?? ?? ?? 53 E8 0A 00 00 00 02 D2 75 05 8A 16 46 12 D2 C3` | FSG 1.0-1.1 entry stub | - |
| MEW | packer | x86 | 0.75 | `E9 ?? ?? ?? FF 0C ?? 00 00 00 00 00 00 00 00 00` | MEW 11 SE entry stub (jmp back, then 0C) | - |
| MEW | packer | x86 | 0.6 | `33 C0 E9 ?? ?? FF FF` | MEW 10 entry stub (xor eax, eax; jmp back) | - |
| Upack | packer | x86 | 0.9 | `BE ?? ?? ?? ?? AD 8B F8 95 A5 33 C0 33 C9 AB 48 AB F7 D8` | Upack 0.1x-0.2x entry stub | - |
| Upack | packer | x86 | 0.85 | `BE ?? ?? ?? ?? AD 8B F8 95 AD 91 F3 A5 AD` | Upack 0.24-0.31 entry stub | - |
| Upack | packer | x86 | 0.85 | `6A 07 BE ?? ?? ?? ?? AD 8B F8 59 95 F3 A5` | Upack 0.22-0.23 entry stub | - |
| Upack | packer | x86 | 0.85 | `BE ?? ?? ?? ?? AD 50 FF 76 34 EB 7C 48 01` | Upack 0.36-0.399 entry stub | - |
| Upack | packer | x86 | 0.85 | `60 E8 09 00 00 00 ?? ?? ?? ?? E9 06 02 00 00 33 C9 5E 87 0E` | Upack 0.28-0.399 DLL stub | - |
| NsPack | packer | x86 | 0.85 | `9C 60 E8 00 00 00 00 5D B8 07 00 00 00 2B E8 8D B5` | NsPack 2.x/3.0 entry stub | - |
| NsPack | packer | x86 | 0.8 | `9C 60 E8 00 00 00 00 5D 83 ED 07 8D` | NsPack 3.1-3.7 entry stub | - |
| NsPack | packer | x86 | 0.75 | `9C 60 E8 00 00 00 00 5D B8 ?? ?? ?? ?? 2D ?? ?? ?? ??` | NsPack 1.x entry stub | - |
| Petite | packer | x86 | 0.85 | `B8 ?? ?? ?? ?? 68 ?? ?? ?? ?? 64 FF 35 00 00 00 00 64 89 25 00 00 00 00 66 9C 60 50` | Petite 2.1/2.2 entry stub | - |
| Petite | packer | x86 | 0.75 | `B8 ?? ?? ?? ?? 66 9C 60 50` | Petite 1.4-2.x entry stub (mov eax; pushfw; pushad; push eax) | - |
| Petite | packer | x86 | 0.85 | `66 9C 60 E8 CA 00 00 00 03 00 04 00 05 00 06 00` | Petite 1.2 entry stub | - |
| RLPack | packer | x86 | 0.85 | `60 E8 00 00 00 00 8B 2C 24 83 C4 04` | RLPack entry stub | - |
| RLPack | packer | x86 | 0.85 | `80 7C 24 08 01 0F 85 ?? ?? ?? ?? 60 E8 00 00 00 00 8B 2C 24 83 C4 04` | RLPack DLL stub | - |
| WWPack32 | packer | x86 | 0.85 | `53 55 8B E8 33 DB EB 60 0D 0A 0D 0A 57 57 50 61 63 6B 33 32` | WWPack32 1.x stub (jumps over the text 'WWPack32') | - |
| PEBundle | packer | x86 | 0.8 | `9C 60 E8 02 ?? ?? ?? 33 C0 8B C4 83 C0 04 93 8B E3 8B 5B FC 81 EB` | PEBundle 0.2-3.x stub | - |
| Shrinker | packer | x86 | 0.7 | `55 8B EC 56 57 75 ?? 68 00 01 00 00 E8` | Shrinker 3.x entry stub | - |
| MaskPE | packer | x86 | 0.8 | `B8 18 00 00 00 64 8B 18 83 C3 30 C3 40 3E 0F B6 00 C1 E0 ?? 83 C0 ?? 36 01 04 24 C3` | MaskPE 2.0 entry stub | - |
| EPack | packer | x86 | 0.6 | `60 68 ?? ?? ?? ?? B8 ?? ?? ?? ?? FF 10` | !EP (EXE Pack) 1.0 entry stub | - |
| kkrunchy | packer | x86 | 0.85 | `BD 08 ?? ?? 00 C7 45 00 ?? ?? ?? 00 FF 4D 08 C6 45 0C 05 8D 7D 14 31 C0 B4 04 89 C1 F3 AB BF` | kkrunchy 0.23 entry stub | - |
| kkrunchy | packer | x86 | 0.8 | `BD ?? ?? ?? ?? C7 45 00 ?? ?? ?? 00 B8 ?? ?? ?? 00 89 45 04 89 45 54 50 C7 45 10` | kkrunchy 0.23 alpha 2 entry stub | - |
| Crinkler | packer | x86 | 0.85 | `B8 00 00 42 00 31 DB 43 EB 58` | Crinkler 0.3-0.4 entry stub | - |
| Crinkler | packer | x86 | 0.85 | `B9 ?? ?? ?? ?? 01 C0 68 ?? ?? ?? ?? 6A 00 58 50 6A 00 5F 48 5D BB 03 00 00 00 BE ?? ?? ?? ?? E9` | Crinkler 0.1-0.2 entry stub | - |
| MoleBox | packer | x86 | 0.8 | `E8 00 00 00 00 60 E8 4F 00 00 00` | MoleBox 2.x entry stub | - |
| PEShield | protector | x86 | 0.85 | `60 E8 ?? ?? ?? ?? 41 4E 41 4B 49 4E 5D 83 ED 06 EB 02 EA 04` | PE-SHiELD 0.2 entry stub (contains the text 'ANAKIN') | - |
| ASProtect | protector | x86 | 0.85 | `68 01 ?? ?? ?? E8 01 00 00 00 C3 C3` | ASProtect 1.2x-2.x entry stub (push; call; ret; ret) | - |
| ASProtect | protector | x86 | 0.85 | `60 E8 01 00 00 00 90 5D 81 ED ?? ?? ?? ?? BB ?? ?? ?? ?? 03 DD 2B 9D` | ASProtect 1.0 entry stub | - |
| ASProtect | protector | x86 | 0.8 | `90 60 E8 03 00 00 00 E9 EB 04 5D 45 55 C3 E8 01 00 00 00 EB 5D BB ED FF FF FF 03 DD 81 EB` | ASProtect SKE 2.x entry stub (nop before the ASPack-style stub) | - |
| Themida/WinLicense | protector | x86 | 0.9 | `B8 ?? ?? ?? ?? 60 0B C0 74 68 E8 00 00 00 00 58 05 53 00 00 00 80 38 E9 75 13 61 EB 45` | Themida/WinLicense 1.8-2.x entry stub | 1.8.x-1.9.x |
| Themida/WinLicense | protector | x86 | 0.9 | `B8 ?? ?? ?? ?? 60 0B C0 74 58 E8 00 00 00 00 58 05 ?? 00 00 00 80 38 E9 75` | Themida/WinLicense 1.0-1.8 entry stub | 1.0.x-1.8.0 |
| Themida/WinLicense | protector | x86 | 0.75 | `8B C5 8B D4 60 E8 00 00 00 00 5D 81 ED` | Themida 1.0-1.2 entry stub | 1.x (no compression, SecureEngine) |
| Themida/WinLicense | protector | x86 | 0.85 | `83 EC 04 50 53 E8 01 00 00 00 CC 58 8B D8 40` | Themida/WinLicense 2.0-2.1 entry stub (sub esp, 4; push eax, ebx; call over int3; pop eax) | 2.0.1.0-2.1.8.0 |
| Themida/WinLicense | protector | x86 | 0.85 | `83 EC 04 50 53 E8 01 00 00 00 CC 58 89 C3 40 2D ?? ?? ?? ?? 2D ?? ?? ?? ?? 05 ?? ?? ?? ?? 80 3B CC 75 ?? C6 03 00` | Themida/WinLicense 2.x entry stub (call over int3; checks the int3 byte) | 2.x |
| Themida/WinLicense | protector | x64 | 0.85 | `48 83 EC 08 50 53 E8 01 00 00 00 CC 58 48 89 C3 48 FF C0 48 2D ?? ?? ?? ?? 48 2D ?? ?? ?? ?? 48 05 ?? ?? ?? ?? 80 3B CC 75 ?? C6 03 00` | Themida/WinLicense 2.x x64 entry stub (call over int3; checks the int3 byte) | 2.x |
| EXECryptor | protector | x86 | 0.85 | `E8 ?? ?? ?? ?? 05 ?? ?? ?? ?? FF E0 E8 ?? ?? ?? ?? 05 ?? ?? ?? ?? FF E0 E8 04 00 00 00 FF FF FF FF 5E C3` | EXECryptor 2.2-2.4 entry stub | - |
| EXECryptor | protector | x86 | 0.85 | `55 8B EC 83 C4 F4 56 57 53 BE ?? ?? ?? ?? B8 00 00 ?? ?? 89 45 FC 89 C2 8B 46 0C 09 C0 0F 84` | EXECryptor 2.0/2.1 entry stub | - |
| EXECryptor | protector | x86 | 0.8 | `E8 24 00 00 00 8B 4C 24 0C C7 01 17 00 01 00 C7 81` | EXECryptor 1.x entry stub (SEH trick) | - |
| Armadillo | protector | x86 | 0.9 | `60 E8 00 00 00 00 5D 50 51 0F CA F7 D2 9C F7 D2 0F CA EB 0F B9 EB 0F B8 EB 07 B9 EB 0F 90 EB 08 FD EB 0B F2 EB` | Armadillo 3.x-5.x entry stub | - |
| Armadillo | protector | x86 | 0.9 | `60 E8 00 00 00 00 5D 50 51 EB 0F ?? EB 0F ?? EB 07 ?? EB 0F ?? EB 08 FD EB 0B F2 EB F5 EB F6 F2 EB 08 FD EB E9` | Armadillo 3.0-3.7 entry stub | - |
| Yoda's Crypter | protector | x86 | 0.8 | `55 8B EC 53 56 57 60 E8 00 00 00 00 5D 81 ED ?? ?? ?? ?? B9 ?? ?? ?? ?? 81 E9 ?? ?? ?? ?? 8B D5 81 C2` | yoda's Crypter 1.x entry stub | - |
| Yoda's Protector | protector | x86 | 0.85 | `E8 03 00 00 00 EB 01 ?? BB 55 00 00 00 E8 03 00 00 00 EB 01 ?? E8` | yoda's Protector 1.02-1.03 entry stub | - |
| Yoda's Protector | protector | x86 | 0.8 | `55 8B EC 53 56 57 60 E8 00 00 00 00 5D 81 ED ?? ?? ?? ?? E8 03 00 00 00 EB 01` | yoda's Protector 1.0 entry stub | - |
| SVKP | protector | x86 | 0.85 | `60 E8 00 00 00 00 5D 81 ED 06 00 00 00 EB 05 B8 ?? ?? ?? ?? 64 A0 23 00 00 00` | SVKP 1.3x-1.4x entry stub | - |
| tElock | protector | x86 | 0.85 | `C1 EE 00 66 8B C9 EB 01 EB 60 EB 01 EB 9C E8 00 00 00 00 5E 83 C6` | tElock 0.4x-0.5x entry stub | - |
| tElock | protector | x86 | 0.7 | `E9 ?? ?? FF FF 00 00 00 ?? ?? ?? ?? ?? ?? ?? 00 00 00 00 00 00 00 00 00` | tElock 0.9x-1.0 entry stub (jmp back over an import table) | - |
| Enigma Protector | protector | x86 | 0.65 | `60 E8 00 00 00 00 5D 83 ED 06 81 ED` | Enigma Protector 1.0x-1.2 entry stub | - |
| Enigma Protector | protector | x86 | 0.65 | `60 E8 00 00 00 00 5D 83 C5 FA 81 ED` | Enigma Protector 1.1x entry stub | - |
| Microsoft Visual C++ | compiler | x86 | 0.3 | `E8 ?? ?? ?? ?? E9 ?? ?? ?? ??` | MSVC 2005+ x86 mainCRTStartup (call __security_init_cookie; jmp __tmainCRTStartup) | - |
| Microsoft Visual C++ | compiler | x86 | 0.4 | `55 8B EC 83 7D 0C 01 75 05 E8 ?? ?? ?? ?? FF 75 10 FF 75 0C FF 75 08 E8 ?? ?? ?? ?? 83 C4 0C 5D C2 0C 00` | MSVC 2015+ x86 _DllMainCRTStartup | - |
| Microsoft Visual C++ | compiler | x86 | 0.4 | `8B FF 55 8B EC 83 7D 0C 01 75 05 E8 ?? ?? ?? ?? 5D E9` | MSVC 2008-2013 x86 _DllMainCRTStartup | - |
| Microsoft Visual C++ | compiler | x64 | 0.35 | `48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 E9` | MSVC x64 mainCRTStartup (sub rsp, 28h; call __security_init_cookie; add rsp, 28h; jmp) | - |
| Microsoft Visual C++ | compiler | x64 | 0.35 | `48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 49 8B F8 8B DA 48 8B F1 83 FA 01 75 05 E8` | MSVC 2015+ x64 _DllMainCRTStartup | - |
| Microsoft Visual C++ | compiler | x86 | 0.4 | `6A ?? 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? BF 94 00 00 00 8B C7 E8` | MSVC 7.x x86 WinMainCRTStartup | - |
| Microsoft Visual C++ | compiler | x86 | 0.4 | `55 8B EC 6A FF 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 64 89 25 00 00 00 00 83 EC 58 53 56 57 89 65 E8` | MSVC 6 x86 WinMainCRTStartup (Armadillo 4 imitates it) | - |
| Delphi / C++Builder | compiler | x86 | 0.45 | `55 8B EC 83 C4 F0 B8 ?? ?? ?? ?? E8` | Delphi entry point (push ebp; mov ebp, esp; add esp, -10h; mov eax) | - |
| Borland C++ | compiler | x86 | 0.85 | `EB 10 66 62 3A 43 2B 2B 48 4F 4F 4B 90 E9` | Borland C++ entry point (jumps over the text 'fb:C++HOOK') | - |
| Borland C++ | compiler | x86 | 0.6 | `A1 ?? ?? ?? ?? C1 E0 02 A3 ?? ?? ?? ?? 57 51 33 C0 BF` | Borland C++ for Win32 entry point | - |
| GCC (MinGW/Cygwin) | compiler | x86 | 0.45 | `55 89 E5 83 EC 08 C7 04 24 ?? 00 00 00 FF 15 ?? ?? ?? ?? E8` | MinGW GCC 3.x entry point (push ebp; mov ebp, esp; call [__set_app_type]) | - |
| Watcom C/C++ | compiler | x86 | 0.85 | `E9 ?? ?? ?? ?? ?? ?? ?? ?? 57 41 54 43 4F 4D` | Watcom entry point (jmp over the text 'WATCOM') | - |
| LCC-Win32 | compiler | x86 | 0.7 | `64 A1 ?? ?? ?? ?? 55 89 E5 6A ?? 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 50 64 89 ?? ?? ?? ?? ?? 83 EC ?? 53 56 57 89` | LCC-Win32 1.x entry point | - |
| PureBasic | compiler | x86 | 0.75 | `68 ?? ?? 00 00 68 00 00 00 00 68 ?? ?? ?? 00 E8 ?? ?? ?? 00 83 C4 0C 68 00 00 00 00 E8 ?? ?? ?? 00 A3` | PureBasic 4-6 x86 entry point | - |
| PureBasic | compiler | x64 | 0.75 | `48 83 EC ?? 49 C7 C0 ?? ?? ?? ?? 48 31 D2 48 B9 ?? ?? ?? ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 31 C9 E8` | PureBasic 4-6 x64 entry point | - |
| Free Pascal | compiler | x86 | 0.7 | `55 89 E5 C6 05 ?? ?? ?? ?? 00 E8 ?? ?? ?? ?? 6A 00 64 FF 35 00 00 00 00 89 E0 A3` | Free Pascal 2.x x86 entry point | - |
| Tiny C | compiler | x86 | 0.6 | `55 89 E5 81 EC ?? ?? ?? ?? 90 8D 45 ?? 50 E8 ?? ?? ?? ?? 83 C4 ?? B8 ?? ?? ?? ?? 89 45 ?? B8 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4` | Tiny C x86 start-up code (sub esp, imm32; nop: tcc's prologue; __getmainargs call) | - |
| Tiny C | compiler | x64 | 0.6 | `55 48 89 E5 48 81 EC ?? ?? ?? ?? B8 ?? ?? ?? ?? 89 45 ?? B8 ?? ?? ?? ?? 49 89 C2 4C 89 D1 E8` | Tiny C x64 start-up code (sub rsp, imm32: tcc's prologue) | - |
| Tiny C | compiler | x86 | 0.4 | `55 89 E5 81 EC ?? ?? ?? ?? 90 E8` | Tiny C x86 prologue (sub esp, imm32; nop; call) | - |
| Digital Mars C/C++ | compiler | x86 | 0.5 | `55 8B EC 64 8B 15 ?? ?? ?? ?? 6A FF 68` | Digital Mars C/C++ entry point (push ebp; mov ebp, esp; mov edx, fs:[...]; push -1; push) | - |

Two more entry-point checks: a `push imm32; call` whose pushed address holds
the `VB5!` project header (Visual Basic 5/6, 0.95), and a stub that adjusts the
exception context's EIP (`mov edx, [esp+0Ch]` ... `add [edx+0B8h]`), as
Obsidium's entry code does (0.8).

### Section names

Exact matches of the stored 8-byte section name (ignoring case):

| Detection | Category | Confidence | Section names |
|---|---|---|---|
| UPX | packer | 0.8 | `UPX0`, `UPX1`, `UPX2`, `UPX3`, `.UPX0`, `.UPX1`, `.UPX2` |
| ASPack | packer | 0.8 | `.aspack`, `ASPack` |
| MPRESS | packer | 0.85 | `.MPRESS1`, `.MPRESS2` |
| Themida/WinLicense | protector | 0.85 | `.themida`, `Themida`, `.winlice` |
| VMProtect | protector | 0.85 | `.vmp0`, `.vmp1`, `.vmp2` |
| Enigma Protector | protector | 0.85 | `.enigma1`, `.enigma2` |
| NsPack | packer | 0.85 | `.nsp0`, `.nsp1`, `.nsp2`, `nsp0`, `nsp1`, `nsp2` |
| PECompact | packer | 0.7 | `PEC2`, `PEC2TO`, `PEC2MO`, `pec`, `pec1`, `pec2`, `pec3`, `pec4`, `pec5`, `pec6` |
| Petite | packer | 0.8 | `.petite` |
| RLPack | packer | 0.8 | `.RLPack` |
| MEW | packer | 0.7 | `MEW` |
| Upack | packer | 0.8 | `.Upack`, `.ByDwing` |
| kkrunchy | packer | 0.8 | `kkrunchy` |
| PELock | protector | 0.8 | `PELOCKnt` |
| Perplex PE-Protector | protector | 0.8 | `.perplex` |
| Yoda's Protector | protector | 0.8 | `.yP`, `.y0da` |
| SVKP | protector | 0.8 | `.svkp` |
| WWPack32 | packer | 0.8 | `.WWPACK`, `.WWP32` |
| Shrinker | packer | 0.8 | `.shrink1`, `.shrink2`, `.shrink3` |
| Simple Pack | packer | 0.7 | `.spack` |
| MaskPE | packer | 0.8 | `.MaskPE` |
| NeoLite | packer | 0.8 | `.neolite`, `.neolit` |
| PEShield | protector | 0.8 | `PESHiELD` |
| ProCrypt | packer | 0.8 | `ProCrypt` |
| RPCrypt | packer | 0.8 | `.RPCrypt`, `RCryptor` |
| StarForce | protector | 0.8 | `.sforce3` |
| VProtect | protector | 0.8 | `VProtect` |
| EPack | packer | 0.8 | `!EPack` |
| PEBundle | packer | 0.8 | `pebundle`, `PEBundle` |
| .NET Reactor | protector | 0.85 | `.reacto` |
| WinZip Self-Extractor | installer | 0.8 | `_winzip_` |
| Gentee Installer | installer | 0.7 | `.gentee` |
| WiX Burn bootstrapper | installer | 0.95 | `.wixburn` |
| NSIS | installer | 0.8 | `.ndata` |
| Wise Installer | installer | 0.9 | `.WISE` |
| D (DMD/LDC) | compiler | 0.6 | `.minfo`, `._deh` |
| ImpREC (rebuilt imports) | tool | 0.6 | `.mackt` |

In addition, two or more sections whose stored names are blank (empty or
spaces only) or contain bytes outside printable ASCII are reported as
Themida/WinLicense with confidence 0.4. Themida writes such names, but other
protectors can as well, so treat this one as a hint.

### Imports, headers and the Rich header

| Detection | Evidence |
|---|---|
| .NET assembly | a valid CLR header (0.9; the evidence names the runtime, metadata version and flags); together with a valid CLR header, imports `mscoree.dll!_CorExeMain` or `_CorDllMain` (0.9). The import alone is no evidence: native code can import the stub to pass for .NET, which raises the anomaly `mscoree_import_without_clr` instead |
| .NET mixed-mode assembly | the CLR header's ILONLY flag is clear (0.6; native code, C++/CLI or precompiled; NATIVE_ENTRYPOINT is named) |
| Visual Basic 6, Visual Basic 5 | imports `MSVBVM60.DLL` or `MSVBVM50.DLL` (0.9) |
| Delphi / C++Builder | imports a Borland package (`*.bpl`, 0.7), `borlndmm.dll` (0.6) or a `SysInit@@` symbol (0.8); a section named `.itext` (0.5); sections named `CODE` and `DATA` (0.5); with other Delphi evidence also linker version 2.25 (0.3) and the timestamp `0x2A425E19` (0.5) |
| Borland C++ | with other Borland C++ evidence, linker version 2.25 (0.3) |
| GCC (MinGW/Cygwin) | imports a GCC runtime DLL: `libgcc_s_dw2-1.dll`, `libgcc_s_seh-1.dll`, `libgcc_s_sjlj-1.dll`, `libstdc++-6.dll`, `libwinpthread-1.dll` (0.7); linker major version 2 (GNU ld) when there is no Borland evidence (0.4) |
| Clang/LLVM | imports `libc++.dll` or `libunwind.dll` (0.7); linker version 14.0 without a Rich header, as lld-link writes it (0.5, only when the file content is available) |
| Rust | imports the Rust standard library `std-<hash>.dll` (0.8) |
| Microsoft Visual C++ | a Rich header (0.7); its linker entry with the exact toolset, for example `Rich header: Linker1400 build 30133, Visual Studio 2019 16.11 (MSVC 14.29.30133)` (0.2); the Visual Studio release for the linker version when a Rich header is present (0.2); imports of an MSVC runtime: `MSVCR70`-`MSVCR120`, `MSVCP70`-`MSVCP140`, `VCRUNTIME140`, `VCRUNTIME140_1` (0.6, with the Visual Studio version) |
| Go | linker version 3.0 together with other Go evidence (0.4) |

Linker versions are mapped to Visual Studio releases: 5.x Visual C++ 5.0, 6.0
Visual C++ 6.0, 7.0 and 7.10 Visual Studio .NET 2002/2003, 8.0 to 12.0 Visual
Studio 2005 to 2013, 14.0-14.09 2015, 14.1x 2017, 14.2x 2019, 14.30-14.49 2022,
and 14.50 or later "newer than 2022". Managed (.NET) images skip the linker
heuristics.

### .NET metadata

For assemblies with a valid CLR header, the `#Strings` heap (and, UTF-16
encoded, the `#US` heap) is searched for the names protectors leave behind:

| Detection | Category | Confidence | Name in the metadata |
|---|---|---|---|
| ConfuserEx | protector | 0.95 | `ConfusedByAttribute` |
| SmartAssembly | protector | 0.95 | `SmartAssembly.Attributes` |
| SmartAssembly | protector | 0.8 | `PoweredByAttribute` |
| Dotfuscator | protector | 0.95 | `DotfuscatorAttribute` |
| Babel Obfuscator | protector | 0.95 | `BabelObfuscatorAttribute` |
| Babel Obfuscator | protector | 0.8 | `BabelAttribute` |
| Agile.NET | protector | 0.95 | `ObfuscatedByAgileDotNetAttribute` |
| Agile.NET | protector | 0.95 | `<AgileDotNetRT>` |
| Agile.NET | protector | 0.9 | `AgileDotNetRT` |
| DNGuard | protector | 0.95 | `ZYXDNGuarder` |
| DNGuard | protector | 0.9 | `HVMRuntm.dll` |
| Costura.Fody | bundler | 0.95 | `costura.costura.dll.compressed` |
| .NET Reactor | protector | 0.95 | `Eziriz's ".NET Reactor"` |

Also: `Costura` and `AssemblyLoader` in the metadata (Costura.Fody, 0.8); the
`ConfuserEx v` version string (ConfuserEx, 0.9, with the version); Obfuscar's
string-hiding IL routine together with `InitializeArray` and `GetString` (0.8);
`AssemblyInfoAttribute` with Crypto Obfuscator's IL (0.8); names made of
zero-width characters together with `fefef` at the start of the first section
(Eazfuscator.NET, 0.7).

### Resources and the overlay

| Detection | Evidence |
|---|---|
| py2exe | a resource of type `PYTHONSCRIPT` (0.9), starting with py2exe's magic `12 34 56 78` (0.6) |
| AutoHotkey | a resource named `>AUTOHOTKEY SCRIPT<` (0.95) |
| IExpress | an RCDATA resource named `CABINET` (0.85) |
| NSIS, Inno Setup, 7-Zip SFX, WinRAR SFX, ZIP self-extractor, CAB self-extractor (WiX Burn bootstrapper with a `.wixburn` section), InstallShield, Wise Installer, PyInstaller | the overlay type (0.5-0.9; Inno Setup with its version, PyInstaller with the Python version from its archive cookie) |

Version information values (and key names) that name installers:

| Detection | Category | Confidence | Version information text or key |
|---|---|---|---|
| Inno Setup | installer | 0.85 | `Inno Setup` |
| NSIS | installer | 0.85 | `Nullsoft Install System` |
| InstallShield | installer | 0.75 | `InstallShield` |
| Wise Installer | installer | 0.8 | `Wise Installation` |
| Setup Factory | installer | 0.75 | `Setup Factory` |
| Advanced Installer | installer | 0.75 | `Advanced Installer` |
| Smart Install Maker | installer | 0.75 | `Smart Install Maker` |
| WinRAR SFX | installer | 0.8 | `WinRAR self-extracting` |
| 7-Zip SFX | installer | 0.75 | `7z SFX` |
| IExpress | installer | 0.7 | `Wextract` |
| Squirrel installer | installer | 0.9 | `SquirrelAwareVersion` |

The overlay is identified from its first bytes (ZIP, 7-Zip, RAR, CAB, gzip,
bzip2, xz, Inno Setup `zlb\x1a`/`idska32\x1a`, Borland TD32 and CodeView debug
information, PDF, PNG, OLE/MSI, DER/PKCS#7, a PE image, a shebang line
followed by a ZIP archive as script launchers append it), from cookies in its
first 64 KiB (NSIS, Inno Setup, 7-Zip SFX configuration, InstallShield, Wise,
WinRAR SFX messages) and from the PyInstaller cookie in the last 4 KiB of the
file; the type is shown in the report and in the `overlay` finding. The
report's Overlay row uses the same accounting as that finding: bytes that are
only the certificate table (as in every Authenticode-signed file), the COFF
symbol table, debug data or alignment padding are shown as, for example,
`55,112 bytes at 0x1e8000 (the certificate table only; no appended data)`,
and otherwise the size of the appended data is named besides them.

### Content markers and versions

These byte strings are searched in the first 256 MiB of the file:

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
| Intel C++ | compiler | 0.9 | the file | `Intel(R) C++ Compiler for ` |
| Intel C++ | compiler | 0.7 | the file | `Please verify that both the operating system and the processor support Intel(R) ` |
| Zig | compiler | 0.85 | the file | `ZIG_DEBUG_COLOR` (UTF-16) |
| D (DMD/LDC) | compiler | 0.9 | the file | `This program will continue, but will not operate when using DMD ` |
| Watcom C/C++ | compiler | 0.9 | the file | `WATCOM C/C++32 Run-Time system` |
| Watcom C/C++ | compiler | 0.7 | the file | `Open Watcom` |
| Borland C++ | compiler | 0.9 | the file | `Borland C++ - Copyright` |
| Borland C++ | compiler | 0.9 | the file | `fb:C++HOOK` |
| PyInstaller | bundler | 0.9 | the file | `MEI\x0c\x0b\x0a\x0b\x0e` |
| NSIS | installer | 0.9 | the file | `\xef\xbe\xad\xdeNullsoftInst` |
| AutoIt | bundler | 0.9 | the file | `AU3!EA06` |
| AutoIt | bundler | 0.9 | the file | `AU3!EA05` |
| Inno Setup | installer | 0.9 | the file | `Inno Setup Setup Data (` |
| Inno Setup | installer | 0.85 | the file | `rDlPtS` |
| 7-Zip SFX | installer | 0.9 | the file | `;!@Install@!UTF-8!` |
| Wise Installer | installer | 0.85 | the file | `Wise Installation Wizard` |
| Smart Install Maker | installer | 0.7 | the file | `Smart Install Maker` |
| Nuitka | bundler | 0.9 | the file | `__nuitka_version__\x00` |
| Nuitka | bundler | 0.85 | the file | `NUITKA_ONEFILE_PARENT` |
| py2exe | bundler | 0.8 | the file | `PY2EXE_VERBOSE` |
| Node.js single executable | bundler | 0.9 | the file | `NODE_SEA_BLOB` |
| pkg (Node.js) | bundler | 0.9 | the file | `pkg/prelude/bootstrap.js` |
| nexe (Node.js) | bundler | 0.9 | the file | `<nexe~~sentinel>` |
| Electron | bundler | 0.6 | the file | `electron.asar` |
| AutoHotkey | bundler | 0.9 | the file | `>AUTOHOTKEY SCRIPT<` (UTF-16) |
| Squirrel installer | installer | 0.6 | the file | `SquirrelTemp` |

Also: `/rustc/` or `\rustc\` followed by a 40-digit lower-case commit hash and
a separator (Rust, 0.8; the evidence names the commit); the Go version from
the build-information header (both the inline form of Go 1.18+ and the
pointer form of older versions); `FPC x.y.z [yyyy/mm/dd]` (Free Pascal, 0.85,
with the version); `Chrome/x Electron/y` (Electron, 0.9, with both versions);
cx_Freeze's three start-up error messages together (0.85); the .NET apphost
bundle signature (`.NET single-file bundle` with a bundle header offset, 0.9;
`.NET application host` without one, 0.6); with other GHC evidence, the GHC
version stored after `GHC version` in the runtime information table (0.1);
the target and version that follow Intel's compiler banner
(`Intel(R) C++ Compiler for 32-bit applications, Version 11.1 ...`).

### UPX pack header

The `UPX!` pack header in the PE headers is decoded: version (from the
string before it or from `$Id: UPX x.yz`), format (win32/pe, win64/pe) and
compression method (NRV2B/D/E, LZMA, DEFLATE), and its checksum is verified.
A valid header adds evidence to UPX (0.3). When the UPX stub or the UPX
section names are present but the header is missing or fails its checksum,
or when the stub and header are present but the sections were renamed, the
file is reported as `UPX (modified)` (0.7) and the anomaly `upx_modified` is
raised: such files defeat `upx -d`.

### Versions of other packers and protectors

- MPRESS writes `Win32 .EXE.`, `Win64 .EXE.`, `Win32 .DLL.`, `Win64 .DLL.` or
  `It's .NET EXE` into the DOS header at offset 0x2E and its version
  (`v2.19`) into the 16 bytes before offset 0x200: MPRESS (0.6, with the
  version).
- PECompact 2.x/3.x store `PEC2` and a build number in the PointerToRelocations
  and PointerToLinenumbers fields of the first section header: PECompact
  (0.6); the build is mapped to the release (for example build 20240 is
  2.78a, 20348 is 3.03.23b; 0 is 2.20-2.68, an unknown build is named as
  `2.x (build N)` or `3.x (build N)`).
- ASPack and Themida/WinLicense embed no version string; the release range of
  the matched entry stub is named (see the Version column above). With the
  ASPack section names `.aspack` and `.adata` but no versioned stub, ASPack
  gets "2.12 or later" (0.2); the section names `.themida` or `.winlice`
  without one of the older entry stubs mean Themida/WinLicense 3.x (0.0, only
  the version).

### Linker DOS headers

- Tiny C (tcc): tcc's DOS header and stub (the PE header at 0x80), linker
  version 6.0 and no Rich header (0.6; Microsoft's link.exe 6.0 writes a Rich
  header). With the start-up code signatures above, both together give 0.84.
- Digital Mars C/C++: the DOS stub `Requires Win32   $` of OPTLINK, with the PE
  header at 0x60 (0.5), plus a section named `.CRT$XIA` (0.3). When the file
  also has D evidence, the stub is counted for D (DMD/LDC) instead (0.3),
  since 32-bit DMD links with OPTLINK too. Linker version 7.80 names Digital
  Mars 8.38-8.45, 8.0 names 8.52-8.57 (0.1).

## User signatures

Set `pe_triage.signatureFile` to a PEiD `userdb.txt` file or to a JSON file to
check your own signatures in addition to the built-in ones. Matches are
detections of the category `user` (or the category the JSON entry names)
whose evidence names the file. A file that cannot be read is reported in the
report header and the log; triage then runs with the built-in signatures
only. Entries that cannot be used (for example invalid tokens) are skipped and
counted in the report header.

PEiD format (`;` starts a comment; `ep_only = false` searches the first MiB of
the entry point's section instead of comparing at the entry point):

```
[My packer 1.0 -> Someone]
signature = 60 BE ?? ?? ?? ?? 8D BE ?0
ep_only = true
```

JSON format (`entry` takes a pattern as above, `section` a section name,
`content` a literal string searched in the file; `category` is one of
`packer`, `protector`, `compiler`, `installer`, `bundler`, `tool`, `user`;
`confidence` is 0.05-0.99, default 0.7):

```
{"signatures": [
  {"name": "My protector", "category": "protector", "confidence": 0.8,
   "entry": "60 E8 ?? ?? ?? ??", "ep_only": true},
  {"name": "My bundler", "category": "bundler", "content": "MYBUNDLE!"},
  {"name": "Custom section", "section": ".mine"}
]}
```

Files up to 8 MiB and 20,000 signatures are read; a full PEiD database
(about 4,300 signatures) takes about 0.1 s to load and is cached until the
file changes.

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
| `wx_section` | high | a section is both writable and executable |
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
| `header_sizes_inconsistent` | low | with a Rich header (Microsoft link.exe): SizeOfCode or SizeOfInitializedData far from the sum of the sections, or BaseOfCode in no code section |
| `machine_magic_mismatch` | high | a 64-bit Machine with a PE32 header or a 32-bit Machine with a PE32+ header |
| `optional_header_size_unusual` | medium | SizeOfOptionalHeader larger than standard (a gap before the section table); smaller values are `malformed_structure` |
| `not_executable_image` | medium | IMAGE_FILE_EXECUTABLE_IMAGE is clear |
| `unusual_image_base` | medium | ImageBase 0, not 64 KiB aligned, or in kernel space for an image that is not a driver or boot application |
| `pe_header_misplaced` | medium | e_lfanew inside the DOS header or after the start of the section data |
| `dos_stub_missing` | low | the PE header directly follows the DOS header |
| `e_lfanew_unaligned` | low | e_lfanew is not a multiple of 4 |
| `unusual_directory_count` | low | NumberOfRvaAndSizes is not 16 |
| `malformed_structure` | low | a structural problem found while parsing, for example a section table or import table cut off by the end of the file (up to 10, then a summary) |

### Data directories, imports and exports

| Check | Severity | Condition |
|---|---|---|
| `directory_outside_image` | medium | a directory ends beyond SizeOfImage |
| `directory_not_in_file` | medium | no file data backs a directory |
| `directory_size_mismatch` | low | a directory with an RVA but size 0, or a size but RVA 0 |
| `directory_in_headers` | low | a directory other than the bound imports lies in the headers |
| `directories_overlap` | low | two directories overlap (the IAT and bound imports excepted) |
| `reserved_directory_used` | low, medium for #15 | the architecture or reserved directory, or the global-pointer directory on x86/x64/ARM64, is set |
| `imports_in_packer_section` | medium if writable, low otherwise | the import directory or IAT lies in an executable section that is writable or not named like a code section (`.text`, `CODE`, driver `INIT` and `PAGE` sections are expected) |
| `few_imports_high_entropy` | high | fewer than 10 imported functions (delay-loaded ones included) and a high-entropy section other than the resources (not for .NET) |
| `no_imports` | medium, low for DLLs | code but no imported or delay-loaded functions (not for .NET or resource-only images) |
| `dynamic_import_resolution` | low | imports (or delay-loads) LoadLibrary* and GetProcAddress with fewer than 20 functions in total |
| `dll_without_exports` | low | a DLL (not .NET, not resource-only) exports nothing |
| `export_outside_image` | medium | exports point into the headers or outside every section |
| `export_outside_code` | low | none of the exports lies in an executable section |
| `proxy_dll` | low | all exports are forwarded (as in proxy DLLs used for DLL hijacking) |
| `forwarded_exports` | info | some exports are forwarded |
| `export_name_mismatch` | info | the export directory names another DLL than the file |
| `export_table_malformed` | medium | NumberOfFunctions above 65536, more names than functions, or unreadable tables |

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
| `timestamp_before_1993` | low | the COFF timestamp predates the PE format (the detail notes Borland's fixed value 0x2A425E19) |
| `timestamp_predates_toolchain` | medium | with a Rich header: the COFF timestamp is more than 120 days older than the release of the linker named by the Rich header (or the optional header) |
| `timestamp_mismatch` | low | a debug directory entry has a different non-zero timestamp than the COFF header |
| `export_timestamp_mismatch` | low | the export directory timestamp differs from the COFF timestamp by more than a day |
| `resource_timestamp_mismatch` | low | a plausible resource directory timestamp differs from the COFF timestamp by more than a day |

### Rich header, .NET, resources, overlay and signature

| Check | Severity | Condition |
|---|---|---|
| `rich_checksum_invalid` | medium | the Rich header key does not match its checksum |
| `rich_padding_invalid` | medium | the three DWORDs after `DanS` do not decode to zero |
| `rich_linker_mismatch` | medium | the Rich header's linker version differs from the optional header's, or a Rich header with linker version 2.x/3.x |
| `rich_header_stripped` | low | no Rich header although the linker version (6-14, not lld's 14.0) and Visual C++ runtime imports point to link.exe |
| `clr_header_invalid` | high | the COM descriptor directory is set but the CLR header is invalid (cb below 72, no metadata, no `BSJB`, no table stream); the native checks run as usual |
| `mscoree_import_without_clr` | medium | the image imports `mscoree.dll!_CorExeMain` or `_CorDllMain` but has no valid CLR header (no COM descriptor directory, or an invalid header): the import does not make it an assembly, so it is not counted as .NET evidence |
| `clr_metadata_unusual` | medium | duplicate, non-standard or extra metadata streams, `#~` together with `#-`, streams beyond the metadata |
| `clr_native_entry_point` | info | NATIVE_ENTRYPOINT is set |
| `high_entropy_section` | medium if executable, low otherwise | section entropy at or above `pe_triage.entropyThreshold` |
| `high_entropy_resource` | low | RCDATA or custom resources of at least 4 KiB with high entropy (one finding listing them) |
| `embedded_pe_in_resource` | high | a resource holds a PE image |
| `resource_loop` | high | the resource tree contains a loop |
| `resource_tree_malformed` | medium | resource directories or data that are not backed by file data, too deep or too many |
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
| `upx_modified` | medium | the UPX stub or sections without a valid `UPX!` header, or renamed UPX sections |

### Mitigations, relocations and load configuration

| Check | Severity | Condition |
|---|---|---|
| `aslr_without_relocations` | medium for DLLs, low otherwise | DYNAMIC_BASE is set but there are no base relocations or IMAGE_FILE_RELOCS_STRIPPED is set |
| `dll_without_relocations` | low | a DLL without base relocations |
| `mitigations_disabled` | low | with a Rich header and linker 10 or later: DYNAMIC_BASE or NX_COMPAT not set (not for drivers and .NET) |
| `force_integrity_unsigned` | info | FORCE_INTEGRITY is set but there is no embedded signature (a catalog signature must cover the file) |
| `guard_cf_inconsistent` | low | GUARD_CF is set but the load configuration's GuardFlags do not mark the image as instrumented |
| `no_seh_with_handlers` | low | x86: NO_SEH is set but the load configuration lists SafeSEH handlers |
| `load_config_invalid` | medium | the load configuration is not backed by file data, its Size is below 8, or it is cut off |
| `load_config_size_mismatch` | low | the directory size differs from the structure's Size (Windows XP's 0x40 and 0x70 excepted) |
| `security_cookie_outside_image` | low | the SecurityCookie address lies outside the image |

## Rich header, imphash, checksum and TLS

- **Rich header**: located through the `Rich` marker before the PE header and
  decoded back to the `DanS` start. Each entry is shown with its product id,
  tool name (for example `Utc1900_CPP`, the C++ compiler of the 14.x toolsets,
  or `Linker1400`), kind, build number, the Visual Studio release of that
  build (for example `Visual Studio 2022 17.14 (MSVC 14.44.35207)`) and count.
  Product ids follow the public `@comp.id` lists (0x00-0x10E); objects without
  a `@comp.id` (other compilers) appear as `Unknown` with id 0. The key is
  checked against the checksum link.exe computes over the DOS header and stub
  (without `e_lfanew`) and the entries, and the padding after `DanS` is
  checked. The Rich header hash is the MD5 of the decoded header, the value
  pefile's `get_rich_header_hash()` returns.
- **Imphash**: the MD5 of `dll.function` strings joined by commas, in import
  order, as pefile's `get_imphash()` computes it: names lower-cased, `.dll`,
  `.ocx` and `.sys` removed, imports by ordinal named through pefile's tables
  for `oleaut32.dll`, `ws2_32.dll` and `wsock32.dll` and as `ord<N>`
  otherwise, and the same names skipped. Delay-load imports are not part of
  it, as in pefile.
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
`reproducible_build`, `overlay_unexplained` and `overlay_explained`) are
optional when reading; for reports stored before them the reproducible-build
flag is taken from the `reproducible_build` finding and the overlay is shown
without the breakdown.

**Export folder triage...** writes the folder summary as CSV (columns
`score`, `file`, `status`, `detections`, `anomalies`, `file_size`, `md5`,
`sha1`, `sha256`, `imphash`; skipped files have an empty score and the reason
in `status`), as JSON (`"format": "pe-triage-batch"`, `"schema": 1`, with the
folder, triage time, PE Triage version, user signature status, whether the
run was cancelled or stopped, the files and the skipped files) or as the
Markdown table of the report tab.

## Robustness and security

- No network access, no telemetry, no `eval`/`exec`, no subprocesses. Files are
  written only by the export commands, to the path you choose, and read only
  from the file behind the view, the folder you choose and the signature file
  you configure.
- The parsers use a bounds-checked reader and hard limits: 2048 sections, 4096
  import and delay-import descriptors, 8192 imported functions, 16384 exports,
  4096 resources (three levels, loop detection), 512-byte names, 64 debug
  entries, 256 TLS callbacks, 32 metadata streams, 16 certificate entries, four
  entry-point jumps, a 64 KiB window for the Rich header, 16 MiB for stored
  JSON and 8 MiB for signature files. Malformed input raises one error type,
  never a crash; a damaged table is skipped and reported.
- Names taken from the file are escaped in the Markdown report, so a crafted
  section, resource, version or file name cannot inject markup or links.

## Limitations

- Detection is signature based. Packers and protectors outside the lists above
  and stubs that are mutated beyond the patterns are not recognised (add your
  own through `pe_triage.signatureFile`), and there is no unpacking or
  emulation; the jump chain follows only the five simple transfers listed
  above.
- Some protectors have no stable entry stub (VMProtect, PELock, StarForce,
  newer Themida/WinLicense and Enigma versions); they are found by section
  names or not at all.
- Compiler detection covers the toolchains listed above. Several are found
  only by strings their run-time libraries carry, so a stripped or unusual
  build can be missed: Nim (run-time file names and messages, `NimMain`;
  `.nim.c` names appear only with debug information), GHC/Haskell (the RTS
  information table and RTS option messages; programs that replace the RTS
  are missed), Intel C++ (its compiler banner, which is only in the file when
  the compiler's object comment records survive, and the CPU-dispatch message
  of `/Qx` builds). Intel C++ objects carry no Microsoft `@comp.id`, so the
  Rich header cannot name the Intel compiler (its linker entries name the
  Microsoft linker used with it); a file built by Intel C++ without either
  string is reported as Microsoft Visual C++. Tiny C is recognised by its
  start-up code and its linker's headers, so a tcc object linked by another
  linker is missed; Digital Mars C/C++ is recognised by OPTLINK's DOS stub
  and its start-up code. Other compilers (for example Pelles C, Swift,
  Kotlin/Native, Ada/GNAT and Fortran compilers) are not detected, apart from
  the linker they used.
- Versions: only the tools listed under "with the version" above report one;
  for ASPack and Themida/WinLicense it is the release range of a stub
  variant, not a string from the file, and newer releases that reuse an old
  stub are reported with the old range.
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

## Tests

Run from the repository root:

```
python -m pip install pytest
python -m pytest tests/ -v
```

The tests need only the standard library and pytest; pefile is used as a
reference implementation when it is installed. Binary Ninja is replaced by a
stub of its Python API (`tests/fake_binaryninja`), so no license is needed.
The suite covers:

- known-answer vectors: the Rich header of python.exe 3.14.6 as written by
  link.exe, imphash, checksum and Rich values computed with pefile for fixed
  synthetic images, Shannon entropy values, product-id and build tables, and
  timestamp formatting;
- synthetic PE32 and PE32+ images from a test-only builder (an independent
  writer of every structure the parser reads, including delay imports,
  exports, resource trees, version information, CLR metadata, load
  configurations, relocations and certificates), parsed back field by field;
- every signature, section name, content marker, .NET marker, version marker,
  overlay type and anomaly check, with clean reference images that must stay
  free of findings;
- cross-checks with pefile (imphash, Rich header, checksum, entropy, TLS) on
  synthetic images and, when present, on Windows system files and the running
  Python interpreter;
- seeded fuzzing with `random.Random(42)`: thousands of mutated images, Rich
  headers, TLS directories, end-to-end triage runs with report round trips,
  JSON documents, imphash inputs, byte reader calls, byte patterns, comment
  merges and entropy inputs;
- JSON round trips of reports and stored state (and reading schema 1),
  rejection of malformed documents, and user signature files;
- the Binary Ninja glue: commands and their enablement, settings, background
  tasks, cancellation, error messages, confirmation, comments, tags, functions
  and symbols, undo grouping, metadata, export, re-runs that replace the
  previous run's comments and tags, the folder command with per-file failure
  isolation and its CSV/JSON/Markdown export, and loading the folder under a
  random package name;
- static rules: relative imports, standard-library-only core without mutable
  module state, no `eval`/`exec`/network/process modules, Python 3.10
  compatible syntax, and `plugin.json`.

`tests/test_api_conformance.py` parses the Python API sources of a local Binary
Ninja installation (found automatically or through `BN_INSTALL_DIR`) and checks
that every API name, signature and enum value the plugin and the stub use
exists there. It is skipped when no installation is found.

## Repository layout

```
__init__.py            entry point loaded by Binary Ninja
plugin.json            extension manifest
pe_triage/
  plugin.py            settings, commands, background tasks
  bn_adapter.py        Binary Ninja glue (reading, annotating, tags, stored state)
  core/                standard-library-only logic
    pe_parser.py       headers, sections, imports, delay imports, debug directory
    exports.py, resources.py, clr.py, loadconfig.py, certificate.py
                       export directory, resource tree and version information,
                       CLR header and metadata, load configuration, certificates
    entry.py           jump chain from the entry point
    overlay.py         overlay types and the PyInstaller cookie
    signatures.py      detection logic; sigdata.py holds the signature tables
    patterns.py        hex byte patterns with wildcards
    userdb.py          PEiD and JSON user signature files
    rich_header.py     Rich header decoding and checksum
    richdb.py          Rich product ids and MSVC builds
    imphash.py         import hash
    ordinals.py        ordinal tables from pefile (generated)
    tls.py             TLS directory and callbacks
    anomalies.py       anomaly checks and score
    entropy.py         Shannon entropy
    checksum.py        PE checksum
    report.py          triage of one file
    render.py          Markdown and text reports
    batch.py           folder triage summary (Markdown, text, CSV, JSON)
    serialize.py       JSON reports and stored state
    annotate.py        comment lines
    reader.py, errors.py, timefmt.py
tests/                 pytest suite, PE builder and the Binary Ninja stub
tools/gen_ordinals.py  regenerates core/ordinals.py from pefile (not used at run time)
```

## Credits and license

MIT License, Copyright (c) 2026 Kazuma Matsumoto. See `LICENSE`.

The ordinal tables in `pe_triage/core/ordinals.py` are copied from pefile
2024.8.26 by Ero Carrera (MIT License; the notice is included in that file).
The imphash definition is Mandiant's (2014). Entry-point signatures follow the
publicly documented stub prologues of the respective packers and compiler
start-up routines as collected in the public PEiD and Detect It Easy
databases (for UPX, its open-source stubs); the section names come from public
lists of packer section names, the Rich product ids from the public lists of
`@comp.id` values. No packer or malware code is included. PE Anomaly Triage is
not affiliated with Vector 35, Microsoft or the authors of the detected tools.
Binary Ninja is a trademark of Vector 35 Inc.; Windows and Visual Studio are
trademarks of Microsoft Corporation.
