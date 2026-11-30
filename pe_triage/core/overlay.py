"""What the data appended to a PE image (the overlay) is.

:func:`classify_overlay` compares the start of the overlay with a table of
file signatures (archives, installers, an appended PE image, PKCS#7 data,
debug information) and looks for a few cookies in its first 64 KiB and its
last 4 KiB (NSIS, Inno Setup, 7-Zip SFX configuration, PyInstaller).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional, Tuple

from .reader import Buffer, ByteReader

__all__ = [
    "OVERLAY_SCAN",
    "MAGICS",
    "OverlayInfo",
    "PyInstallerCookie",
    "classify_overlay",
    "find_embedded_pe",
    "parse_pyinstaller_cookie",
]

#: Bytes at the start of the overlay searched for embedded cookies.
OVERLAY_SCAN = 0x10000
#: Bytes at the end of the file searched for the PyInstaller cookie.
TAIL_SCAN = 0x1000
PYINSTALLER_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"

# (magic at the start of the overlay, kind, description)
MAGICS: Tuple[Tuple[bytes, str, str], ...] = (
    (b"PK\x03\x04", "zip", "ZIP archive"),
    (b"PK\x05\x06", "zip", "ZIP archive (empty)"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"),
    (b"Rar!\x1a\x07\x01\x00", "rar", "RAR 5 archive"),
    (b"Rar!\x1a\x07\x00", "rar", "RAR archive"),
    (b"MSCF\x00\x00\x00\x00", "cab", "Microsoft cabinet (CAB)"),
    (b"\x1f\x8b\x08", "gzip", "gzip data"),
    (b"BZh", "bzip2", "bzip2 data"),
    (b"\xfd7zXZ\x00", "xz", "xz data"),
    (b"zlb\x1a", "inno", "Inno Setup compressed data"),
    (b"idska32\x1a", "inno", "Inno Setup data (idska32)"),
    (b"FB09", "debug", "Borland TD32 debug information"),
    (b"FB0A", "debug", "Borland TD32 debug information"),
    (b"NB09", "debug", "CodeView NB09 debug information"),
    (b"NB11", "debug", "CodeView NB11 debug information"),
    (b"%PDF", "pdf", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "image", "PNG image"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "OLE compound file (MSI or Office document)"),
)

# (cookie anywhere in the first OVERLAY_SCAN bytes, kind, description)
_COOKIES: Tuple[Tuple[bytes, str, str], ...] = (
    (b"\xef\xbe\xad\xdeNullsoftInst", "nsis", "NSIS installer data"),
    (b"Inno Setup Setup Data (", "inno", "Inno Setup setup data"),
    (b";!@Install@!UTF-8!", "7z-sfx", "7-Zip SFX configuration"),
    (b"InstallShield", "installshield", "InstallShield data"),
    (b"Wise Installation Wizard", "wise", "Wise installer data"),
    (b"***messages***", "rar-sfx", "WinRAR SFX messages"),
)


@dataclass(frozen=True)
class PyInstallerCookie:
    offset: int
    package_length: int
    toc_offset: int
    toc_length: int
    python_version: str = ""
    python_library: str = ""


@dataclass(frozen=True)
class OverlayInfo:
    """``kind`` is a short machine-readable type (``""`` when unknown), ``description`` the text shown."""

    kind: str = ""
    description: str = ""
    embedded_pe: Optional[int] = None
    pyinstaller: Optional[PyInstallerCookie] = None
    version: str = ""


def find_embedded_pe(data: bytes, limit: int = OVERLAY_SCAN) -> Optional[int]:
    """Offset in ``data`` of the first ``MZ`` header whose ``e_lfanew`` leads to ``PE\\0\\0`` (None if none)."""
    position = data.find(b"MZ", 0, limit)
    tries = 0
    while position >= 0 and tries < 256:
        tries += 1
        if position + 0x40 <= len(data):
            e_lfanew = struct.unpack_from("<I", data, position + 0x3C)[0]
            if 0x40 <= e_lfanew <= 0x1000 and position + e_lfanew + 4 <= len(data):
                if data[position + e_lfanew:position + e_lfanew + 4] == b"PE\x00\x00":
                    return position
        position = data.find(b"MZ", position + 1, limit)
    return None


def parse_pyinstaller_cookie(data: Buffer) -> Optional[PyInstallerCookie]:
    """The PyInstaller CArchive cookie in the last 4 KiB of ``data`` (the whole file), if any.

    PyInstaller 2.1 and later write ``magic, length, toc offset, toc length,
    python version, python library name`` (88 bytes, big-endian); older
    versions write the first five fields only.
    """
    view = ByteReader(data).view
    start = max(0, len(view) - TAIL_SCAN)
    tail = bytes(view[start:])
    position = tail.rfind(PYINSTALLER_MAGIC)
    if position < 0:
        return None
    record = tail[position:]
    if len(record) < 24:
        return None
    length, toc, toc_length, version = struct.unpack_from(">IIII", record, 8)
    library = ""
    if len(record) >= 88:
        library = record[24:88].split(b"\x00", 1)[0].decode("latin-1", "replace")
    text = ""
    if 20 <= version < 1000:  # 27 = 2.7, 38 = 3.8, 312 = 3.12
        text = f"{version // 100}.{version % 100}" if version >= 100 else f"{version // 10}.{version % 10}"
    return PyInstallerCookie(start + position, length, toc, toc_length, text, library)


def classify_overlay(data: Buffer, start: int, end: Optional[int] = None) -> OverlayInfo:
    """Identify the overlay ``data[start:end]`` (``data`` is the whole file)."""
    view = ByteReader(data).view
    stop = len(view) if end is None else max(start, min(end, len(view)))
    head = bytes(view[start:min(stop, start + OVERLAY_SCAN)])
    pyinstaller = parse_pyinstaller_cookie(view) if stop == len(view) else None
    embedded = find_embedded_pe(head)
    if head.startswith(b"MZ") and embedded == 0:
        return OverlayInfo("pe", "PE image", 0, pyinstaller)
    for magic, kind, description in MAGICS:
        if head.startswith(magic):
            return OverlayInfo(kind, description, embedded, pyinstaller)
    if head.startswith(b"#!") and b"PK\x03\x04" in head[:1024]:
        return OverlayInfo("launcher", "shebang line and ZIP archive (script launcher such as Python's distlib)",
                           embedded, pyinstaller)
    if head.startswith(b"0\x82") and len(head) >= 4:
        return OverlayInfo("pkcs7", "DER/PKCS#7 data (possibly an appended signature)", embedded, pyinstaller)
    for cookie, kind, description in _COOKIES:
        position = head.find(cookie)
        if position >= 0:
            version = ""
            if kind == "inno":
                version = head[position + len(cookie):position + len(cookie) + 16].split(b")", 1)[0].decode(
                    "latin-1", "replace")
            text = description if position == 0 else f"{description} at overlay offset {position:#x}"
            return OverlayInfo(kind, text, embedded, pyinstaller, version)
    if pyinstaller is not None:
        return OverlayInfo("pyinstaller", "PyInstaller archive", embedded, pyinstaller)
    if embedded is not None:
        return OverlayInfo("pe", f"PE image at overlay offset {embedded:#x}", embedded, pyinstaller)
    if head and not head.strip(b"\x00"):
        return OverlayInfo("zero", "zero bytes", None, pyinstaller)
    return OverlayInfo()
