from __future__ import annotations

import os
import random
import re
import struct
import time

from pe_builder import PEBuilder, manifest_blob, version_info_blob
from pe_triage.core import resources as resources_module
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.reader import ByteReader
from pe_triage.core.resources import (
    RT_RCDATA,
    ResourceEntry,
    manifest_execution_level,
    parse_resources,
    parse_version_info,
)

VERSION = version_info_blob([("CompanyName", "Example Corp"), ("OriginalFilename", "demo.exe"),
                             ("ProductName", "Demo")])


def _tree(resources, **options):
    built = PEBuilder(resources=resources, **options).build()
    return built, parse_pe(built.bytes()).resources


def test_the_tree_is_walked_with_ids_names_and_languages():
    built, tree = _tree([(RT_RCDATA, 101, 1033, b"first"), (RT_RCDATA, 101, 1031, b"second!"),
                         ("PYTHONSCRIPT", "SCRIPT", 0, b"\x12\x34\x56\x78"), (16, 1, 1033, VERSION)],
                        resource_timestamp=0x12345678)
    assert tree.problems == ()
    assert tree.timestamps == (0x12345678,)
    labels = [entry.label for entry in tree.entries]
    assert labels == ["PYTHONSCRIPT/SCRIPT/0", "RCDATA/101/1033", "RCDATA/101/1031", "VERSION/1/1033"]
    data = built.bytes()
    for entry in tree.entries:
        assert entry.offset is not None
        assert data[entry.offset:entry.offset + entry.size] in (b"first", b"second!", b"\x12\x34\x56\x78", VERSION)
    assert [item.label for item in tree.of_type("pythonscript")] == ["PYTHONSCRIPT/SCRIPT/0"]
    assert len(tree.of_type(RT_RCDATA)) == 2 and tree.of_type(99) == ()
    assert ResourceEntry(77, 1, 0, 0, 0).type_name == "77"


def test_loops_are_detected():
    built, _ = _tree([(RT_RCDATA, 1, 1033, b"x")])
    raw = built.raw_of["rsrc"]
    # point the type entry's subdirectory back at the root directory
    built.u32(raw + 16 + 4, 0x80000000)
    tree = parse_pe(built.bytes()).resources
    assert any("loop" in problem for problem in tree.problems)


def test_unreadable_parts_are_reported_and_skipped():
    built, _ = _tree([(RT_RCDATA, 1, 1033, b"payload"), ("NAMED", 2, 0, b"y")])
    raw = built.raw_of["rsrc"]
    data = bytearray(built.data)
    leaves = [index for index in range(raw, raw + 0x200, 4) if struct.unpack_from("<I", data, index)[0] ==
              built.rva_of["rsrc"] + data[raw:raw + 0x200].find(b"payload")]
    struct.pack_into("<I", data, leaves[0], 0x7FFF0000)  # data RVA of the RCDATA resource
    struct.pack_into("<I", data, raw + 16, 0x80000000 | 0x7FFF)  # name offset of the named type
    tree = parse_pe(bytes(data)).resources
    problems = " | ".join(tree.problems)
    assert "is not backed by file data" in problems
    assert [entry.label for entry in tree.entries] == ["RCDATA/1/1033"]
    assert tree.entries[0].offset is None
    info = parse_pe(PEBuilder(directories={2: (0x7FFF0000, 16)}).build().bytes())
    assert info.resources.problems == ("resource directory at offset 0x0 is not backed by file data",)


def test_depth_and_count_limits(monkeypatch):
    built, _ = _tree([(RT_RCDATA, 1, 1033, b"x")])
    raw = built.raw_of["rsrc"]
    language_entry = raw + 48 + 16  # root (24 bytes), type directory (24 bytes), then the name directory's entry
    entry_target = struct.unpack_from("<I", built.data, language_entry + 4)[0]
    built.u32(language_entry + 4, 0x80000000 | entry_target)  # a fourth level
    tree = parse_pe(built.bytes()).resources
    assert any("deeper than three levels" in problem for problem in tree.problems)
    monkeypatch.setattr(resources_module, "MAX_RESOURCES", 1)
    _, tree = _tree([(RT_RCDATA, 1, 1033, b"x"), (RT_RCDATA, 2, 1033, b"y")])
    assert len(tree.entries) == 1 and any("the rest are ignored" in problem for problem in tree.problems)


def test_a_truncated_directory():
    reader = ByteReader(b"\x00" * 16 + struct.pack("<HH", 0, 0)[:0])
    tree = parse_resources(ByteReader(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 4)), lambda rva: rva, 0, 16)
    assert any("cut off" in problem for problem in tree.problems)
    assert parse_resources(reader, lambda rva: None, 0x1000, 16).entries == ()


def test_version_information():
    info = parse_version_info(VERSION)
    assert info.strings == (("CompanyName", "Example Corp"), ("OriginalFilename", "demo.exe"), ("ProductName", "Demo"))
    assert info.file_version == "1.2.3.4" and info.product_version == "5.6.7.8"
    assert info.get("originalfilename") == "demo.exe" and info.get("Missing") == ""
    assert parse_version_info(b"").strings == ()
    assert parse_version_info(VERSION[:40]).strings == ()
    assert parse_version_info(b"\x02\x00" + VERSION[2:]).strings == ()  # length below the header size
    truncated = parse_version_info(VERSION[:len(VERSION) - 60])
    assert len(truncated.strings) <= 3


def test_version_information_limits(monkeypatch):
    monkeypatch.setattr(resources_module, "MAX_VERSION_STRINGS", 1)
    assert len(parse_version_info(VERSION).strings) == 1
    monkeypatch.setattr(resources_module, "MAX_VERSION_BLOCKS", 2)
    assert parse_version_info(VERSION).strings == ()
    try:
        parse_version_info("text")  # type: ignore[arg-type]
    except TypeError:
        pass
    else:  # pragma: no cover - only reached on a bug
        raise AssertionError("text accepted")


def test_manifest_execution_level():
    assert manifest_execution_level(manifest_blob()) == ("requireAdministrator", "false")
    assert manifest_execution_level(manifest_blob("asInvoker", "true")) == ("asInvoker", "true")
    assert manifest_execution_level(b"\xff\xfe" + manifest_blob("highestAvailable").decode().encode("utf-16-le")) == (
        "highestAvailable", "false")
    assert manifest_execution_level(b"<assembly/>") == ("", "")


# The single regular expressions used before the linear search; kept here as the reference it must agree with.
_OLD_LEVEL = re.compile(r"requestedExecutionLevel[^>]*?\blevel\s*=\s*[\"']([A-Za-z]+)[\"']", re.IGNORECASE)
_OLD_UI_ACCESS = re.compile(r"requestedExecutionLevel[^>]*?\buiAccess\s*=\s*[\"']([A-Za-z]+)[\"']", re.IGNORECASE)
_TOKENS = ("requestedExecutionLevel", "REQUESTEDEXECUTIONLEVEL", "requestedExecutionLevelX", "Level", "level",
           "level='x'", 'level="asInvoker"', "level = 'highestAvailable'", "Xlevel='y'", "uiAccess='true'",
           'uiaccess="False"', "xuiAccess='a'", ">", "<", " ", "\t", "\n", "'", '"', "=", "İ", "ı",
           "K", "_", "a", "1", "/>", "<requestedExecutionLevel ", "level=", "uiAccess=")


def _old_level(text: str):
    level = _OLD_LEVEL.search(text)
    access = _OLD_UI_ACCESS.search(text)
    return (level.group(1) if level else "", access.group(1).lower() if access else "")


def test_the_linear_search_agrees_with_the_old_regular_expressions():
    rng = random.Random(4242)
    for iteration in range(3000):
        text = "".join(rng.choice(_TOKENS) for _ in range(rng.randint(0, 24)))
        expected = _old_level(text)
        assert manifest_execution_level(text.encode("utf-8")) == expected, (iteration, text)
        assert manifest_execution_level(b"\xff\xfe" + text.encode("utf-16-le")) == expected, (iteration, text)
    # an attribute glued to the element name is not an attribute, also when a later element follows
    for text in ("<requestedExecutionLevellevel='x'>", "requestedExecutionLevel Xlevel='a' level='b'",
                 "requestedExecutionLevel >level='a' requestedExecutionLevel level='b'"):
        assert manifest_execution_level(text.encode()) == _old_level(text)


def _crafted_manifest() -> str:
    """64 KiB of element names without any '>': quadratic for the old expressions."""
    unit = "requestedExecutionLevel "
    return unit * (resources_module.MAX_MANIFEST // len(unit))


def test_a_crafted_manifest_is_searched_in_linear_time():
    text = _crafted_manifest()
    blobs = (text.encode("utf-8"), b"\xff\xfe" + text.encode("utf-16-le")[:resources_module.MAX_MANIFEST - 2])
    started = time.perf_counter()
    for _ in range(10):
        for blob in blobs:
            assert manifest_execution_level(blob) == ("", "")
    # algorithmic bound only (the old expressions needed about 3 s per call, 60 s for these 20 calls)
    if os.environ.get("PE_TRIAGE_PERF"):
        assert time.perf_counter() - started < 30.0
    tail = (text[:-240] + "level='requireAdministrator' uiAccess='TRUE'>").encode("utf-8")  # whole units cut
    assert manifest_execution_level(tail) == ("requireAdministrator", "true")
