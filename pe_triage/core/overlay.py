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
import zlib
from dataclasses import dataclass
from typing import Callable, Dict, Optional, Set, Tuple

from .reader import Buffer, ByteReader

__all__ = [
    "OVERLAY_SCAN",
    "MAGICS",
    "OverlayInfo",
    "PyInstallerCookie",
    "classify_overlay",
    "find_embedded_pe",
    "find_pyinstaller_cookie",
    "decode_pyinstaller_cookie",
    "RESOURCE_PE_HEAD",
    "resource_holds_pe",
    "MEDIA_MAGICS",
    "media_format",
    "MediaChecks",
    "MAX_MEDIA_CHECK_WORK",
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

# (magic at the start of a resource, offset of a second magic or -1, second magic, format name): images, audio,
# video, fonts and binary MOF data, whose high entropy is the format's own compression, not a hidden payload
MEDIA_MAGICS: Tuple[Tuple[bytes, int, bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", -1, b"", "PNG image"),
    (b"\xff\xd8\xff", -1, b"", "JPEG image"),
    (b"GIF87a", -1, b"", "GIF image"),
    (b"GIF89a", -1, b"", "GIF image"),
    (b"RIFF", 8, b"WEBP", "WebP image"),
    (b"RIFF", 8, b"WAVE", "WAVE audio"),
    (b"RIFF", 8, b"AVI ", "AVI video"),
    (b"OggS", -1, b"", "Ogg media"),
    (b"ID3", -1, b"", "MP3 audio (ID3 tag)"),
    (b"wOFF", -1, b"", "WOFF font"),
    (b"wOF2", -1, b"", "WOFF2 font"),
    (b"FOMB", -1, b"", "binary MOF data"),
)

# (cookie anywhere in the first OVERLAY_SCAN bytes, kind, description)
_COOKIES: Tuple[Tuple[bytes, str, str], ...] = (
    (b"\xef\xbe\xad\xdeNullsoftInst", "nsis", "NSIS installer data"),
    (b"Inno Setup Setup Data (", "inno", "Inno Setup setup data"),
    (b";!@Install@!UTF-8!", "7z-sfx", "7-Zip SFX configuration"),
)


#: The PyInstaller cookie after its magic: archive length, table of contents offset and length, Python version
#: (big-endian), then the 64-byte Python library name (PyInstaller 3 and later; older cookies end before it).
_COOKIE_FIELDS = struct.Struct(">IIii")
_COOKIE_LIBRARY = 64


@dataclass(frozen=True)
class PyInstallerCookie:
    """Where the PyInstaller archive cookie (its magic) starts in the file, and what it says when it decodes.

    ``python_version`` is empty when the fields after the magic are not a
    consistent cookie (the archive would start before the file, its table of
    contents would lie outside it, or the Python version is not 2.x or 3.x).
    """

    offset: int
    python_version: str = ""
    python_library: str = ""
    archive_length: int = 0
    toc_offset: int = 0
    toc_length: int = 0


def decode_pyinstaller_cookie(data: Buffer, offset: int) -> PyInstallerCookie:
    """The cookie whose magic starts at ``offset``; only the offset when its fields are not consistent."""
    reader = ByteReader(data)
    bare = PyInstallerCookie(offset)
    start = offset + len(PYINSTALLER_MAGIC)
    if offset < 0 or not reader.contains(start, _COOKIE_FIELDS.size):
        return bare
    length, toc_offset, toc_length, version = _COOKIE_FIELDS.unpack_from(reader.view, start)
    raw = reader.read_upto(start + _COOKIE_FIELDS.size, _COOKIE_LIBRARY)
    library = raw.split(b"\x00", 1)[0] if len(raw) == _COOKIE_LIBRARY and b"\x00" in raw else b""
    if library and not all(0x21 <= value < 0x7F for value in library):
        library = b""
    end = start + _COOKIE_FIELDS.size + (_COOKIE_LIBRARY if library else 0)  # the archive ends with the cookie
    major, minor = divmod(version, 100) if version >= 100 else divmod(version, 10)
    if not (major in (2, 3) and 0 <= minor < 100 and end - length >= 0 and length >= end - offset
            and 0 < toc_length and toc_offset + toc_length <= length):
        return bare
    return PyInstallerCookie(offset, f"{major}.{minor}", library.decode("ascii"), length, toc_offset, toc_length)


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


#: Trailing bytes tolerated after the end a media format's own length field or trailer gives (alignment padding).
MEDIA_PADDING = 7
#: Resource sizes some resource compilers round up to (seen on AVI resources of Windows system DLLs).
MEDIA_ALIGNMENT = 0x200
#: Blocks and sub-blocks of a GIF walked at most; a GIF with more is not named (it stays a high-entropy resource).
MAX_GIF_BLOCKS = 1 << 20
#: NUL padding skipped after an ID3v2 tag before the first MPEG frame must start.
MAX_ID3_PADDING = 0x1000


#: Work units the media structure checks of one triage may spend in all (a GIF block counts 1, an Ogg page
#: 1 per 64 bytes plus 1); a span the budget no longer covers is not named and is counted as unchecked.
MAX_MEDIA_CHECK_WORK = 1 << 22
#: GIF blocks walked between two calls of the cancellation poll.
_GIF_POLL_STEPS = 1 << 12

#: Each byte with its bits in reverse order (Ogg's CRC is not reflected, zlib's is).
_BIT_REVERSED = bytes(int(f"{index:08b}"[::-1], 2) for index in range(256))


class _OutOfBudget(Exception):
    """The media check budget of a triage is spent (internal; never leaves :func:`media_format`)."""


class MediaChecks:
    """The media structure checks of one triage: their results per span, a work budget and the poll.

    Resource entries that point at the same bytes are checked once; the
    structure walks of all spans together spend at most ``budget`` work
    units (:data:`MAX_MEDIA_CHECK_WORK`), and ``poll`` (if given) is called
    regularly during a long walk (an exception it raises propagates).  A span
    the budget no longer covers is not named and is listed in ``unchecked``.
    """

    def __init__(self, budget: Optional[int] = None, poll: Optional[Callable[[], None]] = None) -> None:
        self.remaining = max(0, int(MAX_MEDIA_CHECK_WORK if budget is None else budget))
        self.poll = poll
        self.checks = 0  # structure checks run (spans not answered from the stored results)
        self.unchecked: Set[Tuple[int, int]] = set()  # (offset, size) spans left unchecked by the budget
        self._results: Dict[Tuple[int, int], str] = {}

    def spend(self, units: int) -> None:
        """Take ``units`` from the budget, or raise :class:`_OutOfBudget` (the budget is then spent)."""
        if units > self.remaining:
            self.remaining = 0
            raise _OutOfBudget()
        self.remaining -= units

    def is_unchecked(self, offset: int, size: int) -> bool:
        return (offset, size) in self.unchecked


def _ogg_page_crc(page: bytes) -> int:
    """CRC-32 of an Ogg page (polynomial 0x04C11DB7, not reflected, initial value 0, no final XOR; RFC 3533).

    Computed by zlib on the bit-reversed bytes: the reflected CRC of reversed
    input is the bit-reversed non-reflected CRC.
    """
    raw = zlib.crc32(page.translate(_BIT_REVERSED), 0xFFFFFFFF) ^ 0xFFFFFFFF  # initial value 0, no final XOR
    return int(f"{raw:032b}"[::-1], 2)


def _tail(span: memoryview) -> bytes:
    """The last bytes of ``span`` without trailing NUL padding (at most :data:`MEDIA_PADDING` NULs removed)."""
    tail = bytes(span[-(16 + MEDIA_PADDING):])
    stripped = tail.rstrip(b"\x00")
    return stripped if len(tail) - len(stripped) <= MEDIA_PADDING else tail


def _length_matches(declared: int, size: int) -> bool:
    """The format's own total length agrees with the resource's size: up to :data:`MEDIA_PADDING` extra
    bytes, or the size rounded up to a multiple of :data:`MEDIA_ALIGNMENT` (older resource compilers)."""
    return 0 <= size - declared <= MEDIA_PADDING or (declared < size and size == -(-declared // MEDIA_ALIGNMENT)
                                                     * MEDIA_ALIGNMENT)


def _png_ok(span: memoryview) -> bool:
    # the IHDR chunk (length 13) right after the signature, and the IEND chunk with its fixed CRC at the end
    return len(span) >= 8 + 25 + 12 and bytes(span[8:16]) == b"\x00\x00\x00\x0dIHDR" \
        and _tail(span).endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82")


def _jpeg_ok(span: memoryview) -> bool:
    return len(span) >= 4 and _tail(span).endswith(b"\xff\xd9")  # the EOI marker ends the image


def _gif_ok(span: memoryview, checks: MediaChecks) -> bool:
    """Walk the GIF blocks (extensions, images and their sub-blocks) to the trailer, which must be reached."""
    size = len(span)
    if size < 13:
        return False
    position = 13
    if span[10] & 0x80:
        position += 3 * (2 << (span[10] & 7))  # the global color table
    images = 0
    in_block = False  # inside the data sub-blocks of an extension or image
    paid = done = 0  # blocks paid from the budget ahead (per group) and blocks walked
    try:
        for step in range(MAX_GIF_BLOCKS):
            if step == paid:
                if step and checks.poll is not None:
                    checks.poll()
                checks.spend(_GIF_POLL_STEPS)
                paid += _GIF_POLL_STEPS
            done = step + 1
            if position >= size:
                return False
            if in_block:
                length = span[position]
                position += 1 + length
                in_block = length != 0  # the empty sub-block ends the block
                continue
            introducer = span[position]
            if introducer == 0x3B:
                return images > 0
            if introducer == 0x21:
                position += 2
            elif introducer == 0x2C:
                if position + 11 > size:
                    return False
                packed = span[position + 9]
                position += 10 + (3 * (2 << (packed & 7)) if packed & 0x80 else 0) + 1  # + LZW minimum code size
                images += 1
            else:
                return False
            in_block = True
        return False
    finally:
        checks.remaining += max(0, paid - done)  # the unused rest of the last group paid ahead


def _riff_ok(span: memoryview) -> bool:
    return len(span) >= 12 and _length_matches(struct.unpack_from("<I", span, 4)[0] + 8, len(span))


def _ogg_ok(span: memoryview, checks: MediaChecks) -> bool:
    """The first page: stream structure version 0, the beginning-of-stream flag and a matching page CRC."""
    if len(span) < 27 or span[4] != 0 or not span[5] & 0x02:
        return False
    segments = span[26]
    if len(span) < 27 + segments:
        return False
    page = 27 + segments + sum(span[27:27 + segments])
    if page > len(span):
        return False
    checks.spend(1 + page // 64)
    content = bytearray(span[:page])
    content[22:26] = bytes(4)  # the CRC field itself counts as zero
    return _ogg_page_crc(bytes(content)) == struct.unpack_from("<I", span, 22)[0]


def _id3_ok(span: memoryview) -> bool:
    """An ID3v2 header (version 2 to 4, syncsafe size) followed by an MPEG audio frame sync."""
    if len(span) < 10 or span[3] not in (2, 3, 4) or span[4] == 0xFF or any(value & 0x80 for value in span[6:10]):
        return False
    end = 10 + ((span[6] << 21) | (span[7] << 14) | (span[8] << 7) | span[9])
    if span[3] == 4 and span[5] & 0x10:
        end += 10  # the footer
    limit = min(len(span), end + MAX_ID3_PADDING)
    while end < limit and span[end] == 0:
        end += 1
    return end + 2 <= len(span) and span[end] == 0xFF and span[end + 1] & 0xE0 == 0xE0


def _woff_ok(span: memoryview) -> bool:
    return len(span) >= 12 and _length_matches(struct.unpack_from(">I", span, 8)[0], len(span))


def _mof_ok(span: memoryview) -> bool:
    # FOMB, compression type 1, compressed size, uncompressed size; the compressed data follows the 16 bytes
    if len(span) < 16:
        return False
    kind, compressed = struct.unpack_from("<II", span, 4)
    return kind == 1 and _length_matches(16 + compressed, len(span))


#: The structure check of each media format: the magic alone does not name it (encrypted data may start with it).
_MEDIA_CHECKS: Tuple[Tuple[str, Callable[[memoryview, MediaChecks], bool]], ...] = (
    ("PNG image", lambda span, checks: _png_ok(span)),
    ("JPEG image", lambda span, checks: _jpeg_ok(span)),
    ("GIF image", _gif_ok),
    ("WebP image", lambda span, checks: _riff_ok(span)),
    ("WAVE audio", lambda span, checks: _riff_ok(span)),
    ("AVI video", lambda span, checks: _riff_ok(span)),
    ("Ogg media", _ogg_ok),
    ("MP3 audio (ID3 tag)", lambda span, checks: _id3_ok(span)),
    ("WOFF font", lambda span, checks: _woff_ok(span)),
    ("WOFF2 font", lambda span, checks: _woff_ok(span)),
    ("binary MOF data", lambda span, checks: _mof_ok(span)),
)


def media_format(view: Buffer, offset: int, size: int, checks: Optional[MediaChecks] = None) -> str:
    """The media format (:data:`MEDIA_MAGICS`) of the ``size`` bytes at ``offset`` ("" if none).

    The magic number alone is not enough: the format's own structure must
    agree with the whole resource (a length field matching its size, the
    trailer at its end, a walk of its blocks or a page CRC), so a payload that
    merely starts with a media magic is not named.  ``checks`` shares the
    results and the work budget between the calls of one triage (default: a
    fresh :class:`MediaChecks` for this call); a span the budget does not
    cover is not named and is recorded in ``checks.unchecked``.
    """
    data = ByteReader(view).view
    if offset < 0 or offset >= len(data):
        return ""
    span = data[offset:offset + max(0, min(size, len(data) - offset))]
    if checks is None:
        checks = MediaChecks()
    key = (offset, len(span))
    known = checks._results.get(key)
    if known is not None:
        return known
    result = ""
    head = bytes(span[:16])
    for magic, second_at, second, name in MEDIA_MAGICS:
        if head.startswith(magic) and (second_at < 0 or head[second_at:second_at + len(second)] == second):
            check = next(check for known_name, check in _MEDIA_CHECKS if known_name == name)
            checks.checks += 1
            try:
                result = name if check(span, checks) else ""
            except _OutOfBudget:
                checks.unchecked.add(key)
            break
    checks._results[key] = result
    return result


def find_pyinstaller_cookie(data: Buffer) -> Optional[PyInstallerCookie]:
    """The PyInstaller archive cookie in the last 4 KiB of ``data`` (the whole file), if any, decoded."""
    view = ByteReader(data).view
    start = max(0, len(view) - TAIL_SCAN)
    position = bytes(view[start:]).rfind(PYINSTALLER_MAGIC)
    if position < 0:
        return None
    return decode_pyinstaller_cookie(view, start + position)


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
