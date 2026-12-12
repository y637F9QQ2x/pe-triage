"""What the data appended to a PE image (the overlay) is.

:func:`classify_overlay` compares the start of the overlay with a table of
file signatures (archives, compressed data, documents, an appended PE image,
PKCS#7 data, CodeView debug information) and looks for a few cookies in its
first 64 KiB and its last 4 KiB (NSIS, Inno Setup, 7-Zip SFX configuration,
PyInstaller).  Every signature is a magic number from the public
specification of its format or from the tool's own documentation or source
(see ``PROVENANCE.md``).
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
    "find_pyinstaller_cookie",
    "RESOURCE_PE_HEAD",
    "resource_holds_pe",
]

#: Bytes at the start of the overlay searched for embedded cookies.
OVERLAY_SCAN = 0x10000
#: Bytes of a resource that :func:`resource_holds_pe` reads: an ``MZ`` in the first 0x200 bytes, its
#: ``e_lfanew`` (at most 0x1000) and the 4-byte ``PE\0\0`` signature always lie inside them.
RESOURCE_PE_HEAD = 0x200 + 0x1000 + 4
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
)


@dataclass(frozen=True)
class PyInstallerCookie:
    """Where the PyInstaller archive cookie (its magic) starts in the file; the cookie is not decoded."""

    offset: int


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


def resource_holds_pe(view: Buffer, offset: int, size: int) -> bool:
    """True when the resource at file ``offset`` (``size`` bytes, clamped to the file) holds a PE image.

    The image must start (``MZ``) in the first 0x200 bytes; only the first
    :data:`RESOURCE_PE_HEAD` bytes are read, which is all :func:`find_embedded_pe`
    can look at for such a start, so the result does not depend on the
    resource's size beyond that.
    """
    data = ByteReader(view).view
    if offset < 0:
        return False
    available = max(0, min(size, len(data) - offset))
    if available <= 0:
        return False
    head = bytes(data[offset:offset + min(available, RESOURCE_PE_HEAD)])
    return find_embedded_pe(head, 0x200) is not None


def find_pyinstaller_cookie(data: Buffer) -> Optional[PyInstallerCookie]:
    """The PyInstaller archive cookie magic in the last 4 KiB of ``data`` (the whole file), if any."""
    view = ByteReader(data).view
    start = max(0, len(view) - TAIL_SCAN)
    position = bytes(view[start:]).rfind(PYINSTALLER_MAGIC)
    if position < 0:
        return None
    return PyInstallerCookie(start + position)


def classify_overlay(data: Buffer, start: int, end: Optional[int] = None) -> OverlayInfo:
    """Identify the overlay ``data[start:end]`` (``data`` is the whole file)."""
    view = ByteReader(data).view
    stop = len(view) if end is None else max(start, min(end, len(view)))
    head = bytes(view[start:min(stop, start + OVERLAY_SCAN)])
    pyinstaller = find_pyinstaller_cookie(view) if stop == len(view) else None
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
