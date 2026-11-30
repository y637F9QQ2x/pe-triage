from __future__ import annotations

import struct

import pytest

from pe_builder import SCN_BSS, PEBuilder, SectionSpec
from pe_triage.core import tls as tls_module
from pe_triage.core.errors import ParseError
from pe_triage.core.pe_parser import DIR_TLS, parse_pe
from pe_triage.core.tls import find_tls_callbacks, parse_tls_directory


@pytest.mark.parametrize("plus", [False, True])
def test_callbacks_are_found(plus):
    built = PEBuilder(pe32_plus=plus, tls_callbacks=[0x1000, 0x1004, 0x1008]).build()
    data = built.bytes()
    info = parse_pe(data)
    base = built.image_base
    assert find_tls_callbacks(data, info) == [base + 0x1000, base + 0x1004, base + 0x1008]
    directory = parse_tls_directory(data, info)
    assert directory is not None
    assert directory.callbacks == (base + 0x1000, base + 0x1004, base + 0x1008)
    assert directory.problem == ""
    tls_rva = built.rva_of["tls"]
    pointer = 8 if plus else 4
    header = 40 if plus else 24
    assert directory.address_of_callbacks == base + tls_rva + header
    assert directory.address_of_index == base + tls_rva + header + pointer * 4
    assert directory.start_address_of_raw_data == directory.address_of_index + 4
    assert directory.end_address_of_raw_data == directory.start_address_of_raw_data + 8
    assert directory.size_of_zero_fill == 0 and directory.characteristics == 0


def test_no_tls_directory():
    data = PEBuilder().build().bytes()
    info = parse_pe(data)
    assert parse_tls_directory(data, info) is None
    assert find_tls_callbacks(data, info) == []


def test_empty_callback_array_and_null_pointer():
    for options in ({"tls_callbacks": []}, {"tls_callbacks_va": 0}):
        data = PEBuilder(**options).build().bytes()
        info = parse_pe(data)
        directory = parse_tls_directory(data, info)
        assert directory is not None
        assert directory.callbacks == () and directory.problem == ""


def test_unreadable_directory():
    built = PEBuilder(directories={DIR_TLS: (0x7FFF0000, 24)}).build()
    data = built.bytes()
    info = parse_pe(data)
    with pytest.raises(ParseError, match="TLS directory"):
        parse_tls_directory(data, info)
    assert find_tls_callbacks(data, info) == []


def test_callback_array_outside_the_image():
    data = PEBuilder(tls_callbacks_va=0x1000).build().bytes()  # below the image base
    directory = parse_tls_directory(data, parse_pe(data))
    assert directory.callbacks == ()
    assert "outside the image" in directory.problem


def test_callback_array_in_zero_filled_memory():
    built = PEBuilder(
        sections=[SectionSpec(b".text", b"\xc3"), SectionSpec(b".bss", b"", SCN_BSS, virtual_size=0x1000, raw_size=0)],
        tls_callbacks_va=0x400000 + 0x2000,
    ).build()
    data = built.bytes()
    directory = parse_tls_directory(data, parse_pe(data))
    assert directory.callbacks == ()
    assert "filled in at run time" in directory.problem


def test_callback_array_cut_off_by_the_end_of_the_file():
    built = PEBuilder(tls_callbacks=[0x1000, 0x1001]).build()
    raw = built.raw_of["tls"]
    data = bytearray(built.data)
    # move the array pointer to the last four bytes of the file, which hold one non-zero value
    struct.pack_into("<I", data, raw + 12, built.image_base + built.rva_of["tls"] + (len(data) - raw) - 4)
    data[-4:] = b"\x01\x10\x40\x00"
    directory = parse_tls_directory(bytes(data), parse_pe(bytes(data)))
    assert directory.callbacks == (0x401001,)
    assert "runs past the data in the file" in directory.problem


def test_callback_cap(monkeypatch):
    monkeypatch.setattr(tls_module, "MAX_TLS_CALLBACKS", 2)
    data = PEBuilder(tls_callbacks=[0x1000, 0x1001]).build().bytes()
    directory = parse_tls_directory(data, parse_pe(data))
    assert len(directory.callbacks) == 2 and directory.problem == ""
    data = PEBuilder(tls_callbacks=[0x1000, 0x1001, 0x1002]).build().bytes()
    directory = parse_tls_directory(data, parse_pe(data))
    assert len(directory.callbacks) == 2
    assert "more than 2 callbacks" in directory.problem


def test_against_pefile_when_installed():
    pefile = pytest.importorskip("pefile")
    for plus in (False, True):
        data = PEBuilder(pe32_plus=plus, tls_callbacks=[0x1000]).build().bytes()
        reference = pefile.PE(data=data).DIRECTORY_ENTRY_TLS.struct
        directory = parse_tls_directory(data, parse_pe(data))
        assert directory.address_of_callbacks == reference.AddressOfCallBacks
        assert directory.address_of_index == reference.AddressOfIndex
        assert directory.start_address_of_raw_data == reference.StartAddressOfRawData
