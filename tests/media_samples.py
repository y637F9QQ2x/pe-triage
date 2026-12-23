"""Small, structurally valid samples of the media formats that ``overlay.media_format`` names (test helper)."""

from __future__ import annotations

import struct
import zlib
from typing import Dict


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def png(body: bytes) -> bytes:
    header = struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", header) + _chunk(b"IDAT", body) + _chunk(b"IEND", b"")


def _sub_blocks(data: bytes) -> bytes:
    return b"".join(bytes([len(data[i:i + 255])]) + data[i:i + 255] for i in range(0, len(data), 255)) + b"\x00"


def gif(body: bytes, local_table: bool = False, extension: bool = True) -> bytes:
    screen = struct.pack("<HHBBB", 16, 16, 0x80, 0, 0) + bytes(6)  # a global color table of 2 entries
    data = b"GIF89a" + screen
    if extension:
        data += b"\x21\xf9" + _sub_blocks(b"\x00\x00\x00\x00")  # graphic control extension
    packed = 0x81 if local_table else 0
    data += b"\x2c" + struct.pack("<HHHHB", 0, 0, 16, 16, packed) + (bytes(12) if local_table else b"")
    return data + b"\x02" + _sub_blocks(body) + b"\x3b"


def riff(form: bytes, body: bytes) -> bytes:
    return b"RIFF" + struct.pack("<I", 4 + len(body)) + form + body


def _ogg_crc(data: bytes) -> int:
    crc = 0
    for value in data:
        crc ^= value << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) if crc & 0x80000000 else crc << 1
            crc &= 0xFFFFFFFF
    return crc


def ogg(body: bytes, flags: int = 0x02, version: int = 0) -> bytes:
    body = body[:255 * 4]
    segments = [255] * (len(body) // 255) + ([len(body) % 255] if len(body) % 255 else [])
    page = bytearray(b"OggS" + bytes([version, flags]) + bytes(8) + struct.pack("<II", 7, 0) + bytes(4)
                     + bytes([len(segments)]) + bytes(segments) + body)
    page[22:26] = struct.pack("<I", _ogg_crc(bytes(page)))
    return bytes(page)


def _syncsafe(value: int) -> bytes:
    return bytes([(value >> 21) & 0x7F, (value >> 14) & 0x7F, (value >> 7) & 0x7F, value & 0x7F])


def id3(body: bytes, version: int = 3, flags: int = 0, padding: int = 0) -> bytes:
    tag = b"TIT2" + struct.pack(">I", 3) + b"\x00\x00\x00ab"
    footer = b"3DI" + bytes([version, 0, flags]) + _syncsafe(len(tag)) if flags & 0x10 else b""
    return (b"ID3" + bytes([version, 0, flags]) + _syncsafe(len(tag)) + tag + footer + bytes(padding)
            + b"\xff\xfb\x90\x00" + body)


def woff(magic: bytes, body: bytes) -> bytes:
    return magic + b"\x00\x01\x00\x00" + struct.pack(">I", 12 + len(body)) + body


def mof(body: bytes) -> bytes:
    return b"FOMB" + struct.pack("<III", 1, len(body), 4 * len(body)) + body


def samples(body: bytes) -> Dict[str, bytes]:
    """One valid sample of every named format, keyed by the name ``media_format`` gives it."""
    return {
        "PNG image": png(body),
        "JPEG image": b"\xff\xd8\xff\xe0" + body + b"\xff\xd9",
        "GIF image": gif(body),
        "WebP image": riff(b"WEBP", body),
        "WAVE audio": riff(b"WAVE", body),
        "AVI video": riff(b"AVI ", body),
        "Ogg media": ogg(body),
        "MP3 audio (ID3 tag)": id3(body),
        "WOFF font": woff(b"wOFF", body),
        "WOFF2 font": woff(b"wOF2", body),
        "binary MOF data": mof(body),
    }
