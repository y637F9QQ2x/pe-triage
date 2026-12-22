"""The resource directory, version information and the application manifest.

:func:`parse_resources` walks the three-level resource tree (type, name,
language) with hard limits on depth, entry counts and string lengths, and
detects loops.  Damaged parts are skipped and described in
:attr:`ResourceTree.problems`.  :func:`parse_version_info` decodes a
``VS_VERSIONINFO`` block (the strings shown in Explorer's file properties)
and :func:`manifest_execution_level` reads the ``requestedExecutionLevel``
of a manifest without an XML parser.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, List, Mapping, Optional, Set, Tuple, Union

from .reader import ByteReader

__all__ = [
    "RESOURCE_TYPES",
    "RT_RCDATA",
    "RT_VERSION",
    "RT_MANIFEST",
    "MAX_RESOURCES",
    "ResourceEntry",
    "ResourceTree",
    "VersionInfo",
    "parse_resources",
    "parse_version_info",
    "manifest_execution_level",
]

RT_ICON = 3
RT_RCDATA = 10
RT_GROUP_ICON = 14
RT_VERSION = 16
RT_MANIFEST = 24

RESOURCE_TYPES: Mapping[int, str] = MappingProxyType({
    1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING", 7: "FONTDIR", 8: "FONT",
    9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE", 12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION",
    17: "DLGINCLUDE", 19: "PLUGPLAY", 20: "VXD", 21: "ANICURSOR", 22: "ANIICON", 23: "HTML", 24: "MANIFEST",
})

#: Resource data entries read at most.
MAX_RESOURCES = 4096
#: Directory entries visited at most (all levels together).
MAX_DIRECTORY_ENTRIES = 16384
#: Levels of the tree that are read (type, name, language).
MAX_DEPTH = 3
#: Longest resource name read (UTF-16 code units).
MAX_RESOURCE_NAME = 256
#: Distinct non-zero directory timestamps kept.
MAX_TIMESTAMPS = 16
#: Version information blocks decoded at most.
MAX_VERSION_BLOCKS = 512
#: Version strings kept.
MAX_VERSION_STRINGS = 64
#: Longest version string value kept (characters).
MAX_VERSION_VALUE = 1024
#: Manifest bytes searched.
MAX_MANIFEST = 65536
#: Longest execution level kept (characters); the stored state accepts no more.
MAX_LEVEL = 64
#: Resource tree problems kept (a cap notice is always kept, the rest are counted).
MAX_RESOURCE_PROBLEMS = 32

_DIRECTORY = struct.Struct("<IIHHHH")
_ENTRY = struct.Struct("<II")
_DATA_ENTRY = struct.Struct("<IIII")
_REQUESTED = re.compile(r"requestedExecutionLevel", re.IGNORECASE)
_LEVEL = re.compile(r"\blevel\s*=\s*[\"']([A-Za-z]+)[\"']", re.IGNORECASE)
_UI_ACCESS = re.compile(r"\buiAccess\s*=\s*[\"']([A-Za-z]+)[\"']", re.IGNORECASE)

OffsetOf = Callable[[int], Optional[int]]
Key = Union[int, str]


@dataclass(frozen=True)
class ResourceEntry:
    """One resource: its type, name and language keys and its data (``offset`` None when not in the file)."""

    type: Key
    name: Key
    language: int
    data_rva: int
    size: int
    codepage: int = 0
    offset: Optional[int] = None

    @property
    def type_name(self) -> str:
        """``RCDATA``, ``VERSION``, ... for standard types; the name (or number) otherwise."""
        if isinstance(self.type, int):
            return RESOURCE_TYPES.get(self.type, str(self.type))
        return self.type

    @property
    def label(self) -> str:
        return f"{self.type_name}/{self.name}/{self.language}"


@dataclass(frozen=True)
class ResourceTree:
    rva: int
    size: int
    entries: Tuple[ResourceEntry, ...] = ()
    timestamps: Tuple[int, ...] = ()
    problems: Tuple[str, ...] = ()
    #: True when :data:`MAX_RESOURCES` or the directory entry budget stopped the walk (``entries`` is a lower bound).
    truncated: bool = False

    def of_type(self, kind: Key) -> Tuple[ResourceEntry, ...]:
        wanted = kind.upper() if isinstance(kind, str) else kind
        return tuple(item for item in self.entries
                     if (item.type.upper() if isinstance(item.type, str) else item.type) == wanted)


class _Walker:
    def __init__(self, reader: ByteReader, offset_of: OffsetOf, base: int) -> None:
        self.reader = reader
        self.offset_of = offset_of
        self.base = base
        self.entries: List[ResourceEntry] = []
        self.problems: List[str] = []
        self.timestamps: List[int] = []
        self.visited: Set[int] = set()
        self.budget = MAX_DIRECTORY_ENTRIES
        self.stopped = False
        self.dropped = 0

    def problem(self, text: str) -> None:
        if text in self.problems:
            return
        if len(self.problems) < MAX_RESOURCE_PROBLEMS:
            self.problems.append(text)
        else:
            self.dropped += 1

    def result_problems(self) -> Tuple[str, ...]:
        if self.dropped:
            return tuple(self.problems) + (f"{self.dropped} further resource problem(s) suppressed",)
        return tuple(self.problems)

    def name(self, relative: int) -> Optional[str]:
        offset = self.offset_of(self.base + relative)
        if offset is None or not self.reader.contains(offset, 2):
            return None
        length = min(self.reader.u16(offset), MAX_RESOURCE_NAME)
        raw = self.reader.read_upto(offset + 2, 2 * length)
        return raw[:len(raw) & ~1].decode("utf-16-le", "replace")

    def directory(self, relative: int, depth: int, keys: Tuple[Key, ...]) -> None:
        if self.stopped:
            return
        if relative in self.visited:
            self.problem(f"the resource tree contains a loop (directory at offset {relative:#x} is reached twice)")
            return
        self.visited.add(relative)
        offset = self.offset_of(self.base + relative)
        if offset is None or not self.reader.contains(offset, _DIRECTORY.size):
            self.problem(f"resource directory at offset {relative:#x} is not backed by file data")
            return
        _, stamp, _, _, named, numbered = _DIRECTORY.unpack_from(self.reader.view, offset)
        if stamp and stamp not in self.timestamps and len(self.timestamps) < MAX_TIMESTAMPS:
            self.timestamps.append(stamp)
        for index in range(named + numbered):
            if self.budget <= 0 or len(self.entries) >= MAX_RESOURCES:
                # first, and past the problem cap: earlier problems must not hide that data was dropped
                self.problems.insert(0, f"more than {MAX_RESOURCES} resources or {MAX_DIRECTORY_ENTRIES} directory "
                                        "entries; the rest are ignored")
                self.stopped = True
                return
            self.budget -= 1
            position = offset + _DIRECTORY.size + _ENTRY.size * index
            if not self.reader.contains(position, _ENTRY.size):
                self.problem(f"resource directory at offset {relative:#x} is cut off by the end of the file")
                return
            name_field, target = _ENTRY.unpack_from(self.reader.view, position)
            key: Key
            if name_field & 0x80000000:
                text = self.name(name_field & 0x7FFFFFFF)
                if text is None:
                    self.problem(f"resource name at offset {name_field & 0x7FFFFFFF:#x} is not backed by file data")
                    continue
                key = text
            else:
                key = name_field & 0xFFFF
            if target & 0x80000000:
                if depth + 1 >= MAX_DEPTH:
                    self.problem("the resource tree is deeper than three levels; the extra levels are ignored")
                    continue
                self.directory(target & 0x7FFFFFFF, depth + 1, keys + (key,))
            else:
                self.leaf(target, keys + (key,))

    def leaf(self, relative: int, keys: Tuple[Key, ...]) -> None:
        offset = self.offset_of(self.base + relative)
        if offset is None or not self.reader.contains(offset, _DATA_ENTRY.size):
            self.problem(f"resource data entry at offset {relative:#x} is not backed by file data")
            return
        data_rva, size, codepage, _ = _DATA_ENTRY.unpack_from(self.reader.view, offset)
        padded = keys + (0,) * (3 - len(keys))
        language = padded[2] if isinstance(padded[2], int) else 0
        data_offset = self.offset_of(data_rva) if data_rva else None
        if data_offset is None or not self.reader.contains(data_offset, min(size, 1)):
            self.problem(f"data of resource {'/'.join(str(key) for key in padded)} at RVA {data_rva:#x} "
                         "is not backed by file data")
            data_offset = None
        self.entries.append(ResourceEntry(padded[0], padded[1], language, data_rva, size, codepage, data_offset))


def parse_resources(reader: ByteReader, offset_of: OffsetOf, rva: int, size: int) -> ResourceTree:
    """Walk the resource tree whose root is at ``rva``; never raises for bad input."""
    walker = _Walker(reader, offset_of, rva)
    walker.directory(0, 0, ())
    return ResourceTree(rva, size, tuple(walker.entries), tuple(walker.timestamps), walker.result_problems(),
                        walker.stopped)


# ---------------------------------------------------------------------------
# version information
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VersionInfo:
    """``StringFileInfo`` strings (in file order) and the fixed file and product versions."""

    strings: Tuple[Tuple[str, str], ...] = ()
    file_version: str = ""
    product_version: str = ""
    #: Strings not kept because of :data:`MAX_VERSION_STRINGS`.
    dropped_strings: int = 0
    #: True when anything was left out: strings, blocks past :data:`MAX_VERSION_BLOCKS` or cut keys and values.
    truncated: bool = False

    def get(self, key: str) -> str:
        wanted = key.lower()
        for name, value in self.strings:
            if name.lower() == wanted:
                return value
        return ""


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _utf16z(data: bytes, start: int, end: int) -> Tuple[str, int]:
    """String at ``start`` up to its NUL terminator (or ``end``) and the offset after the terminator."""
    position = start
    while position + 1 < end and data[position:position + 2] != b"\x00\x00":
        position += 2
    return data[start:position].decode("utf-16-le", "replace"), min(end, position + 2)


class _VersionParser:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.blocks = 0
        self.strings: List[Tuple[str, str]] = []
        self.fixed: Tuple[str, str] = ("", "")
        self.dropped = 0
        self.truncated = False

    def block(self, start: int, end: int, depth: int) -> int:
        """Decode the block at ``start``; returns the offset of the next sibling."""
        data = self.data
        if start + 6 > end or depth > 4:
            return end
        if self.blocks >= MAX_VERSION_BLOCKS:
            self.truncated = True
            return end
        self.blocks += 1
        length, value_length, kind = struct.unpack_from("<HHH", data, start)
        if length < 6:
            return end
        block_end = min(end, start + length)
        key, position = _utf16z(data, start + 6, block_end)
        position = _align4(position)
        if depth == 0 and value_length >= 52 and position + 52 <= block_end:
            signature, _, file_ms, file_ls, product_ms, product_ls = struct.unpack_from("<IIIIII", data, position)
            if signature == 0xFEEF04BD:
                self.fixed = (f"{file_ms >> 16}.{file_ms & 0xFFFF}.{file_ls >> 16}.{file_ls & 0xFFFF}",
                              f"{product_ms >> 16}.{product_ms & 0xFFFF}.{product_ls >> 16}.{product_ls & 0xFFFF}")
        if depth == 3:  # a String: the value follows the key
            size = value_length * 2 if kind == 1 else value_length
            value, _ = _utf16z(data, position, min(block_end, position + size))
            if len(self.strings) < MAX_VERSION_STRINGS:
                if len(key) > MAX_VERSION_VALUE or len(value) > MAX_VERSION_VALUE:
                    self.truncated = True
                self.strings.append((key[:MAX_VERSION_VALUE], value[:MAX_VERSION_VALUE]))
            else:
                self.dropped += 1
                self.truncated = True
            return _align4(block_end)
        if depth == 0:
            position = _align4(position + value_length)
        elif depth == 1 and key != "StringFileInfo":
            return _align4(block_end)  # VarFileInfo
        while position + 6 <= block_end:
            following = self.block(position, block_end, depth + 1)
            if following <= position:
                break
            position = following
        return _align4(block_end)


def parse_version_info(data: bytes) -> VersionInfo:
    """Decode a ``VS_VERSIONINFO`` resource; damaged input yields whatever could be read."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("version information must be bytes")
    raw = bytes(data)
    parser = _VersionParser(raw)
    parser.block(0, len(raw), 0)
    return VersionInfo(tuple(parser.strings), parser.fixed[0], parser.fixed[1], parser.dropped, parser.truncated)


def _element_attribute(text: str, attribute: re.Pattern[str]) -> Optional[re.Match[str]]:
    """First ``attribute`` match inside a ``requestedExecutionLevel`` element (before its next ``>``).

    Linear in the length of ``text``: each element is searched only up to its closing ``>`` and the
    search continues after it.  The result equals that of the single pattern
    ``requestedExecutionLevel[^>]*?<attribute>``: the attribute cannot contain ``>``, later element
    names before the same ``>`` only search a suffix of the same segment, and ``\\b`` at ``pos``
    still looks at the preceding character.
    """
    position = 0
    while True:
        element = _REQUESTED.search(text, position)
        if element is None:
            return None
        close = text.find(">", element.end())
        if close < 0:
            close = len(text)
        found = attribute.search(text, element.end(), close)
        if found is not None:
            return found
        position = close + 1


def manifest_execution_level(data: bytes) -> Tuple[str, str]:
    """``(level, uiAccess)`` from a manifest's ``requestedExecutionLevel`` ("" where absent)."""
    raw = bytes(data[:MAX_MANIFEST])
    if raw.startswith(b"\xff\xfe"):
        text = raw[2:].decode("utf-16-le", "replace")
    else:
        text = raw.decode("utf-8", "replace")
    level = _element_attribute(text, _LEVEL)
    access = _element_attribute(text, _UI_ACCESS)
    return (level.group(1)[:MAX_LEVEL] if level else "", access.group(1).lower()[:MAX_LEVEL] if access else "")
