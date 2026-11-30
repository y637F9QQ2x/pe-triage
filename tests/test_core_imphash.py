from __future__ import annotations

import hashlib
import random

import pytest

from pe_builder import PEBuilder
from pe_triage.core.imphash import compute_imphash, imphash_string, normalize_import
from pe_triage.core.ordinals import ORDINAL_TABLES, PEFILE_VERSION
from pe_triage.core.pe_parser import parse_pe

# Known answer computed with pefile 2024.8.26 (PE.get_imphash) on a synthetic
# image importing exactly these functions in this order.
REFERENCE_IMPORTS = [
    ("KERNEL32.dll", "LoadLibraryA"), ("KERNEL32.dll", "GetProcAddress"), ("KERNEL32.dll", 5),
    ("WS2_32.dll", 23), ("WS2_32.dll", "connect"), ("WS2_32.dll", 116),
    ("oleaut32.dll", 2), ("oleaut32.dll", 9999),
]
REFERENCE_STRING = (
    "kernel32.loadlibrarya,kernel32.getprocaddress,kernel32.ord5,ws2_32.socket,ws2_32.connect,"
    "ws2_32.wsacleanup,oleaut32.sysallocstring,oleaut32.ord9999"
)
REFERENCE_IMPHASH = "d929a8c073f65b21865d104d00f8f125"


def test_known_answer_from_pefile():
    assert imphash_string(REFERENCE_IMPORTS) == REFERENCE_STRING
    assert compute_imphash(REFERENCE_IMPORTS) == REFERENCE_IMPHASH
    assert compute_imphash(iter(REFERENCE_IMPORTS)) == REFERENCE_IMPHASH
    assert hashlib.md5(REFERENCE_STRING.encode()).hexdigest() == REFERENCE_IMPHASH


def test_known_answer_through_the_parser():
    imports = [("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress", 5]), ("WS2_32.dll", [23, "connect", 116]),
               ("oleaut32.dll", [2, 9999])]
    for plus in (False, True):
        info = parse_pe(PEBuilder(pe32_plus=plus, imports=imports).build().bytes())
        assert compute_imphash(info.import_tuples()) == REFERENCE_IMPHASH


def test_empty_import_list():
    assert compute_imphash([]) == ""
    # imports that pefile skips still produce the hash of the empty string
    assert compute_imphash([("", "x")]) == hashlib.md5(b"").hexdigest()


@pytest.mark.parametrize(
    "dll, function, expected",
    [
        ("KERNEL32.DLL", "ExitProcess", "kernel32.exitprocess"),
        ("comctl32.ocx", "Init", "comctl32.init"),
        ("ntoskrnl.sys", "IoCreateDevice", "ntoskrnl.iocreatedevice"),
        ("ntoskrnl.exe", "IoCreateDevice", "ntoskrnl.exe.iocreatedevice"),
        ("a.b.dll", "F", "a.b.f"),
        ("trailing.", "F", "trailing..f"),
        (".dll", "F", ".f"),
        ("noext", "F", "noext.f"),
        ("api-ms-win-crt-runtime-l1-1-0.dll", "_initterm", "api-ms-win-crt-runtime-l1-1-0._initterm"),
        ("x.dll", "??0Foo@@QAE@XZ", "x.??0foo@@qae@xz"),
        ("x.dll", "a$b.c(d)<e>?_@", "x.a$b.c(d)<e>?_@"),
        ("x.dll", 7, "x.ord7"),
        ("x.dll", "#7", "x.ord7"),
        ("ws2_32.dll", 3, "ws2_32.closesocket"),
        ("WSOCK32.DLL", 1, "wsock32.accept"),
        ("OleAut32.dll", 8, "oleaut32.variantinit"),
        ("ws2_32.dll", 499, "ws2_32.ord499"),
        ("ws2_32", 3, "ws2_32.ord3"),
        ("C:\\Windows\\ws2_32.dll", 3, "c:\\windows\\ws2_32.ord3"),
        ("bad name.dll", "F", "*invalid*.f"),
        ("bad name.dll", 3, "*invalid*.ord3"),
        ("caf\u00e9.dll", "F", "*invalid*.f"),
    ],
)
def test_normalisation(dll, function, expected):
    assert normalize_import(dll, function) == expected


@pytest.mark.parametrize(
    "dll, function",
    [
        ("", "F"),
        ("x.dll", ""),
        ("x.dll", 0),
        ("x.dll", "#0"),
        ("x.dll", "with space"),
        ("x.dll", "dash-name"),
        ("x.dll", "caf\u00e9"),
        ("x.dll", "#"),
        ("x.dll", "#12a"),
        ("x.dll", "#99999"),
        ("x.dll", "#\u0661"),
    ],
)
def test_skipped_imports(dll, function):
    assert normalize_import(dll, function) is None


def test_invalid_argument_types():
    with pytest.raises(TypeError):
        normalize_import("x.dll", True)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        normalize_import("x.dll", 1.5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        normalize_import("x.dll", None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        normalize_import(b"x.dll", "F")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        normalize_import("x.dll", -1)
    with pytest.raises(ValueError):
        normalize_import("x.dll", 0x10000)


def test_ordinal_tables_are_read_only_copies_of_pefile():
    assert PEFILE_VERSION == "2024.8.26"
    assert set(ORDINAL_TABLES) == {"oleaut32.dll", "ws2_32.dll", "wsock32.dll"}
    assert len(ORDINAL_TABLES["oleaut32.dll"]) == 425
    assert len(ORDINAL_TABLES["ws2_32.dll"]) == 196
    assert len(ORDINAL_TABLES["wsock32.dll"]) == 75
    with pytest.raises(TypeError):
        ORDINAL_TABLES["ws2_32.dll"][1] = "x"  # type: ignore[index]


def test_tables_match_pefile_when_installed():
    ordlookup = pytest.importorskip("ordlookup")
    for dll, table in ordlookup.ords.items():
        assert dict(ORDINAL_TABLES[dll.decode()]) == {ordinal: name.decode() for ordinal, name in table.items()}


_NAMES = ["LoadLibraryA", "GetProcAddress", "VirtualAlloc", "socket", "?x@@YAXXZ", "_start", "Bad Name", "", "a-b"]
_DLLS = ["KERNEL32.dll", "ws2_32.dll", "WSOCK32.dll", "OLEAUT32.dll", "user32.DLL", "msvbvm60.dll", "x.ocx",
         "drv.sys", "lib.bpl"]


def test_against_pefile_on_random_images():
    pefile = pytest.importorskip("pefile")
    rng = random.Random(42)
    for case in range(40):
        imports = []
        for _ in range(rng.randint(1, 5)):
            functions = []
            for _ in range(rng.randint(1, 6)):
                functions.append(rng.randint(1, 600) if rng.random() < 0.35 else rng.choice(_NAMES))
            imports.append((rng.choice(_DLLS), functions))
        data = PEBuilder(pe32_plus=bool(case % 2), imports=imports).build().bytes()
        expected = pefile.PE(data=data).get_imphash()
        assert compute_imphash(parse_pe(data).import_tuples()) == expected, imports
