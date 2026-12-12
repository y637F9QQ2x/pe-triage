from __future__ import annotations

import struct

import pytest

from pe_builder import PEBuilder
from pe_triage.core.overlay import (
    MAGICS,
    PYINSTALLER_MAGIC,
    classify_overlay,
    find_embedded_pe,
    find_pyinstaller_cookie,
)
from pe_triage.core.pe_parser import parse_pe

EMBEDDED = PEBuilder().build().bytes()


def _overlay(payload: bytes):
    data = PEBuilder(overlay=payload).build().bytes()
    return classify_overlay(data, parse_pe(data).overlay_offset)


@pytest.mark.parametrize("magic, kind, description", MAGICS, ids=lambda value: value if isinstance(value, str) else "")
def test_every_magic(magic, kind, description):
    info = _overlay(magic + b"\x00" * 32)
    assert (info.kind, info.description) == (kind, description)


def test_embedded_pe_images():
    info = _overlay(EMBEDDED)
    assert info.kind == "pe" and info.description == "PE image" and info.embedded_pe == 0
    later = _overlay(b"junk" * 64 + EMBEDDED)
    assert later.kind == "pe" and later.embedded_pe == 256 and "at overlay offset 0x100" in later.description
    zipped = _overlay(b"PK\x03\x04" + b"\x00" * 60 + EMBEDDED)
    assert zipped.kind == "zip" and zipped.embedded_pe == 64
    assert find_embedded_pe(b"MZ" + b"\x00" * 100) is None  # no PE signature behind e_lfanew
    bogus = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x2000) + b"\x00" * 64
    assert find_embedded_pe(bogus) is None


def test_cookies_and_versions():
    inno = _overlay(b"\x00" * 64 + b"Inno Setup Setup Data (6.2.2) (u)" + b"\x00" * 16)
    assert inno.kind == "inno" and inno.version == "6.2.2" and "at overlay offset 0x40" in inno.description
    assert _overlay(b"\x00\x00\x00\x00\xef\xbe\xad\xdeNullsoftInst").kind == "nsis"
    assert _overlay(b";!@Install@!UTF-8!\r\nTitle=\"x\"").kind == "7z-sfx"
    assert _overlay(b"\x30\x82\x01\x00" + b"\x01" * 64).kind == "pkcs7"
    launcher = _overlay(b"#!C:\\Python314\\python.exe\r\nPK\x03\x04" + b"\x00" * 32)
    assert launcher.kind == "launcher" and "script launcher" in launcher.description
    assert _overlay(b"#!/bin/sh\n" + b"x" * 64).kind == ""
    assert _overlay(b"\x00" * 100).kind == "zero"
    assert _overlay(b"random bytes that mean nothing").kind == ""


def test_pyinstaller_cookie():
    # only the cookie's magic is looked for (its fields are not decoded)
    cookie = PYINSTALLER_MAGIC + b"\x01" * 80
    info = _overlay(b"\x01" * 512 + cookie)
    assert info.kind == "pyinstaller" and info.pyinstaller is not None
    data = PEBuilder(overlay=b"\x01" * 512 + cookie).build().bytes()
    assert info.pyinstaller.offset == data.rindex(PYINSTALLER_MAGIC)
    assert find_pyinstaller_cookie(b"\x00" * 100 + PYINSTALLER_MAGIC).offset == 100
    assert find_pyinstaller_cookie(b"\x00" * 100) is None
    # the magic is searched in the last 4 KiB only
    assert find_pyinstaller_cookie(PYINSTALLER_MAGIC + b"\x00" * 0x1000) is None


def test_removed_installer_cookies_are_not_recognised():
    # identifiers without a public primary source are not built in (see PROVENANCE.md)
    for payload in (b"InstallShield data", b"Wise Installation Wizard", b"***messages***", b"FB09" + b"\x00" * 8,
                    b"idska32\x1a" + b"\x00" * 8):
        assert _overlay(payload).kind == ""


def test_overlay_inside_bounds():
    data = PEBuilder(overlay=b"PK\x03\x04rest").build().bytes()
    start = parse_pe(data).overlay_offset
    assert classify_overlay(data, start, start + 2).kind == ""  # only "PK" is inside the range
