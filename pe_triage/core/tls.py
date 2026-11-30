"""TLS directory and TLS callbacks (code the loader runs before the entry point).

``AddressOfCallBacks`` is a virtual address (not an RVA) of a pointer-sized,
zero-terminated array of callback virtual addresses.  Only callbacks that are
present in the file are found; an array that is filled in at run time (for
example one that lies in a zero-initialised section) reads as empty.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .errors import ParseError
from .pe_parser import DIR_TLS, PEInfo
from .reader import Buffer, ByteReader

__all__ = ["MAX_TLS_CALLBACKS", "TlsDirectory", "parse_tls_directory", "find_tls_callbacks"]

#: Callbacks read at most.
MAX_TLS_CALLBACKS = 256

_TLS32 = struct.Struct("<IIIIII")
_TLS64 = struct.Struct("<QQQQII")


@dataclass(frozen=True)
class TlsDirectory:
    """``IMAGE_TLS_DIRECTORY32/64`` and the callback addresses read from it.

    ``problem`` is empty when the callback array was read up to its
    terminator; otherwise it says why reading stopped early (the callbacks
    found until then are still listed).
    """

    start_address_of_raw_data: int
    end_address_of_raw_data: int
    address_of_index: int
    address_of_callbacks: int
    size_of_zero_fill: int
    characteristics: int
    callbacks: Tuple[int, ...]
    problem: str = ""


def parse_tls_directory(data: Buffer, pe: PEInfo) -> Optional[TlsDirectory]:
    """The TLS directory of ``pe`` (None when the image has none).

    Raises :class:`ParseError` when the directory is declared but its
    structure is not backed by file data.
    """
    reader = ByteReader(data)
    directory = pe.directory(DIR_TLS)
    if not directory.rva:
        return None
    layout = _TLS64 if pe.is_pe32_plus else _TLS32
    offset = pe.rva_to_offset(directory.rva)
    if offset is None or not reader.contains(offset, layout.size):
        raise ParseError(f"TLS directory at RVA {directory.rva:#x} is not backed by file data")
    start, end, index, callbacks_va, zero_fill, characteristics = layout.unpack_from(reader.view, offset)
    callbacks, problem = _read_callbacks(reader, pe, callbacks_va)
    return TlsDirectory(start, end, index, callbacks_va, zero_fill, characteristics, tuple(callbacks), problem)


def _read_callbacks(reader: ByteReader, pe: PEInfo, array_va: int) -> Tuple[List[int], str]:
    if array_va == 0:
        return [], ""
    rva = array_va - pe.image_base
    if not 0 <= rva <= 0xFFFFFFFF:
        return [], f"callback array address {array_va:#x} is outside the image"
    size = pe.pointer_size
    callbacks: List[int] = []
    while True:
        offset = pe.rva_to_offset(rva + len(callbacks) * size)
        if offset is None or not reader.contains(offset, size):
            if not callbacks:
                return callbacks, "callback array is not backed by file data (it may be filled in at run time)"
            return callbacks, "callback array runs past the data in the file"
        value = reader.u64(offset) if size == 8 else reader.u32(offset)
        if value == 0:
            return callbacks, ""
        if len(callbacks) == MAX_TLS_CALLBACKS:
            return callbacks, f"more than {MAX_TLS_CALLBACKS} callbacks; the rest are ignored"
        callbacks.append(value)


def find_tls_callbacks(data: Buffer, pe: PEInfo) -> List[int]:
    """Virtual addresses of the TLS callbacks stored in the file (empty when there are none).

    A TLS directory that cannot be read yields an empty list; use
    :func:`parse_tls_directory` to tell the cases apart.
    """
    try:
        directory = parse_tls_directory(data, pe)
    except ParseError:
        return []
    return list(directory.callbacks) if directory is not None else []
