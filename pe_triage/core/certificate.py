"""The attribute certificate table (``WIN_CERTIFICATE`` entries of the security directory).

The directory holds a file offset, not an RVA.  Every entry is ``dwLength``,
``wRevision`` and ``wCertificateType`` followed by the certificate; entries
start on 8-byte boundaries.  For PKCS#7 (Authenticode) entries the length of
the DER ``SEQUENCE`` is read from its header, so data appended inside the
signed blob (the "signed but modified" trick behind CVE-2013-3900) can be
measured without any cryptography.  Nothing is verified.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .reader import ByteReader

__all__ = [
    "WIN_CERT_REVISION_1_0",
    "WIN_CERT_REVISION_2_0",
    "WIN_CERT_TYPE_PKCS_SIGNED_DATA",
    "MAX_CERTIFICATES",
    "CertificateEntry",
    "CertificateTable",
    "parse_certificates",
    "der_length",
]

WIN_CERT_REVISION_1_0 = 0x0100
WIN_CERT_REVISION_2_0 = 0x0200
WIN_CERT_TYPE_X509 = 0x0001
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
WIN_CERT_TYPE_TS_STACK_SIGNED = 0x0004
#: Entries read at most.
MAX_CERTIFICATES = 16
_HEADER = struct.Struct("<IHH")
#: Bytes copied and checked per step when looking for non-zero data (an entry can be as large as the file).
_ZERO_SCAN = 1 << 20


def _any_nonzero(view: memoryview, start: int, end: int) -> bool:
    """True when ``view[start:end]`` holds a non-zero byte; checked 1 MiB at a time.

    The range is clamped like :meth:`ByteReader.read_upto` reads it: nothing
    before offset 0 is read, and the end is clamped to the buffer.
    """
    if start < 0:
        return False  # read_upto reads nothing at a negative offset
    end = min(end, len(view))
    for low in range(start, end, _ZERO_SCAN):
        chunk = bytes(view[low:min(end, low + _ZERO_SCAN)])
        if chunk.count(0) != len(chunk):
            return True
    return False


def der_length(data: bytes) -> Optional[int]:
    """Total length (header included) of the DER ``SEQUENCE`` at the start of ``data``.

    Returns None for anything that is not a definite-length SEQUENCE.
    """
    if len(data) < 2 or data[0] != 0x30:
        return None
    first = data[1]
    if first < 0x80:
        return 2 + first
    count = first & 0x7F
    if count == 0 or count > 4 or len(data) < 2 + count:
        return None  # indefinite length, or a length field of more than 4 bytes
    return 2 + count + int.from_bytes(data[2:2 + count], "big")


@dataclass(frozen=True)
class CertificateEntry:
    offset: int
    length: int
    revision: int
    certificate_type: int
    der_length: Optional[int] = None
    trailing: int = 0
    trailing_nonzero: bool = False


@dataclass(frozen=True)
class CertificateTable:
    offset: int
    size: int
    entries: Tuple[CertificateEntry, ...] = ()
    problems: Tuple[str, ...] = ()
    #: Bytes inside the directory after the last entry (beyond the 8-byte alignment).
    slack: int = 0
    slack_nonzero: bool = False


def parse_certificates(reader: ByteReader, offset: int, size: int) -> CertificateTable:
    """Walk the certificate entries of the security directory; never raises for bad input."""
    problems: List[str] = []
    entries: List[CertificateEntry] = []
    end = offset + size
    if offset % 8:
        problems.append(f"the certificate table offset {offset:#x} is not 8-byte aligned")
    if end > len(reader):
        problems.append("the certificate table extends beyond the end of the file")
        end = len(reader)
    position = offset
    while position + _HEADER.size <= end and len(entries) < MAX_CERTIFICATES:
        length, revision, kind = _HEADER.unpack_from(reader.view, position)
        if length < _HEADER.size:
            problems.append(f"certificate entry at {position:#x} has dwLength {length}")
            break
        if position + length > end:
            problems.append(f"certificate entry at {position:#x} ({length} bytes) runs past the directory")
            length = end - position
        # the body is not copied: position + length <= end <= len(reader), so it is exactly body_length bytes
        body_start = position + _HEADER.size
        body_length = length - _HEADER.size
        head = reader.read_upto(body_start, min(8, body_length))
        der = der_length(head) if kind == WIN_CERT_TYPE_PKCS_SIGNED_DATA else None
        trailing = 0
        nonzero = False
        if der is not None:
            if der > body_length:
                problems.append(f"the PKCS#7 data at {position:#x} claims {der} bytes but the entry holds {body_length}")
            else:
                trailing = body_length - der
                nonzero = _any_nonzero(reader.view, body_start + der, body_start + body_length)
        if revision not in (WIN_CERT_REVISION_1_0, WIN_CERT_REVISION_2_0):
            problems.append(f"certificate entry at {position:#x} has revision {revision:#06x}")
        if kind not in (WIN_CERT_TYPE_X509, WIN_CERT_TYPE_PKCS_SIGNED_DATA, WIN_CERT_TYPE_TS_STACK_SIGNED):
            problems.append(f"certificate entry at {position:#x} has type {kind:#06x}")
        entries.append(CertificateEntry(position, length, revision, kind, der, trailing, nonzero))
        position += (length + 7) & ~7
    slack = max(0, end - position)
    slack_nonzero = _any_nonzero(reader.view, position, position + slack) if slack else False
    if len(entries) >= MAX_CERTIFICATES and slack:
        problems.append(f"more than {MAX_CERTIFICATES} certificate entries; the rest are ignored")
    return CertificateTable(offset, size, tuple(entries), tuple(problems), slack, slack_nonzero)
