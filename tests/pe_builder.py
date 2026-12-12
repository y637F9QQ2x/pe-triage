"""Programmatic builder for synthetic PE images (test fixtures only).

The builder is an independent writer of the structures the parser reads:
DOS header and stub, Rich header (with its checksum key), COFF and optional
headers (PE32 and PE32+), section table, import directory (names and
ordinals), TLS directory with callbacks, debug directory (CodeView RSDS and
REPRO entries), CLR header, COFF symbol table, overlay and certificate table.
Checksums are computed with straightforward reference implementations
written from the published algorithms, separately from the code under test.
Everything the builder writes is synthetic: the DOS stub is a minimal one of
its own (``mov ax, 4C01h; int 21h`` and a short text), not a linker's stub.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple, Union

#: A minimal DOS program of the builder's own: ``mov ax, 4C01h; int 21h`` (exit with code 1) and a text.
DOS_STUB = (bytes.fromhex("b8014ccd21") + b"Synthetic PE test image.\r\n$").ljust(64, b"\x00")
assert len(DOS_STUB) == 64

SCN_CODE = 0x60000020  # code, execute, read
SCN_RDATA = 0x40000040  # initialized data, read
SCN_DATA = 0xC0000040  # initialized data, read, write
SCN_BSS = 0xC0000080  # uninitialized data, read, write
SCN_RWX = 0xE0000020  # code, read, write, execute

Import = Union[str, int]
ResourceKey = Union[int, str]
Export = Union[str, Tuple[str, Union[int, str]]]


def win_certificate(der_body: int = 64, extra: bytes = b"", revision: int = 0x0200, kind: int = 2,
                    pad: bool = True) -> bytes:
    """A WIN_CERTIFICATE holding a DER SEQUENCE of ``der_body`` content bytes, plus ``extra`` inside the entry."""
    der = b"\x30\x82" + struct.pack(">H", der_body) + b"\x02" * der_body
    body = der + extra
    entry = struct.pack("<IHH", 8 + len(body), revision, kind) + body
    if pad:
        entry += b"\x00" * (-len(entry) % 8)
    return entry


def metadata_root(streams: Sequence[Tuple[str, bytes]], version: str = "v4.0.30319") -> bytes:
    """A CLR metadata root (BSJB) with the given streams."""
    raw_version = version.encode("latin-1") + b"\x00"
    raw_version += b"\x00" * (-len(raw_version) % 4)
    headers = b""
    for name, _ in streams:
        encoded = name.encode("latin-1") + b"\x00"
        encoded += b"\x00" * (-len(encoded) % 4)
        headers += b"\x00" * 8 + encoded
    start = 16 + len(raw_version) + 4 + len(headers)
    out = bytearray(struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(raw_version)) + raw_version
                    + struct.pack("<HH", 0, len(streams)) + headers)
    position = 16 + len(raw_version) + 4
    offset = start
    blobs = b""
    for name, content in streams:
        struct.pack_into("<II", out, position, offset, len(content))
        encoded = name.encode("latin-1") + b"\x00"
        position += 8 + len(encoded) + (-len(encoded) % 4)
        padded = content + b"\x00" * (-len(content) % 4)
        blobs += padded
        offset += len(padded)
    return bytes(out) + blobs


def _version_block(key: str, value: bytes = b"", children: Sequence[bytes] = (), text: bool = False,
                   value_length: Optional[int] = None) -> bytes:
    encoded = key.encode("utf-16-le") + b"\x00\x00"
    head_size = 6 + len(encoded)
    padding = b"\x00" * (-head_size % 4)
    body = value + b"\x00" * (-len(value) % 4)
    for child in children:
        body += child + b"\x00" * (-len(child) % 4)
    length = head_size + len(padding) + len(value) + sum(len(child) + (-len(child) % 4) for child in children)
    if value_length is None:
        value_length = len(value) // 2 if text else len(value)
    return struct.pack("<HHH", length, value_length, 1 if text else 0) + encoded + padding + body


def version_info_blob(strings: Sequence[Tuple[str, str]], file_version: Tuple[int, int, int, int] = (1, 2, 3, 4),
                      product_version: Tuple[int, int, int, int] = (5, 6, 7, 8)) -> bytes:
    """A VS_VERSIONINFO resource with one StringTable (040904B0) and a VarFileInfo block."""
    fixed = struct.pack("<IIIIIIIIIIIII", 0xFEEF04BD, 0x00010000,
                        (file_version[0] << 16) | file_version[1], (file_version[2] << 16) | file_version[3],
                        (product_version[0] << 16) | product_version[1],
                        (product_version[2] << 16) | product_version[3], 0x3F, 0, 0x40004, 1, 0, 0, 0)
    entries = [_version_block(key, value.encode("utf-16-le") + b"\x00\x00", text=True) for key, value in strings]
    table = _version_block("040904B0", children=entries, text=True)
    string_info = _version_block("StringFileInfo", children=[table], text=True)
    var_info = _version_block("VarFileInfo", children=[_version_block("Translation", struct.pack("<HH", 0x409, 1200))],
                              text=True)
    return _version_block("VS_VERSION_INFO", fixed, [string_info, var_info])


def manifest_blob(level: str = "requireAdministrator", ui_access: str = "false") -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\n'
        '<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>\n'
        f'<requestedExecutionLevel level="{level}" uiAccess="{ui_access}"></requestedExecutionLevel>\n'
        '</requestedPrivileges></security></trustInfo></assembly>\n'
    ).encode("utf-8")


def default_clr_streams(strings: Sequence[str] = (), user_strings: Sequence[str] = ()) -> List[Tuple[str, bytes]]:
    heap = b"\x00" + b"".join(text.encode("utf-8") + b"\x00" for text in ["<Module>", "Program", "Main", *strings])
    us = b"\x00" + b"".join(bytes([2 * len(text) + 1]) + text.encode("utf-16-le") + b"\x00" for text in user_strings)
    return [("#~", b"\x00" * 24), ("#Strings", heap), ("#US", us), ("#GUID", b"\x11" * 16),
            ("#Blob", b"\x00\x03\x20\x00\x01")]


def align(value: int, alignment: int) -> int:
    if alignment <= 0:
        return value
    return (value + alignment - 1) // alignment * alignment


def reference_pe_checksum(data: bytes, field_offset: int) -> int:
    """Word-by-word reference of the PE checksum, written separately from the code under test.

    The 16-bit little-endian words of the file are added with end-around
    carry, the two 16-bit halves of the stored CheckSum field are subtracted
    again with borrow, and the file length is added.
    """
    padded = data + b"\x00" * (len(data) % 2)
    total = 0
    for index in range(0, len(padded), 2):
        total += int.from_bytes(padded[index:index + 2], "little")
    while total > 0xFFFF:  # end-around carry
        total = (total & 0xFFFF) + (total >> 16)
    low = int.from_bytes(data[field_offset:field_offset + 2], "little")
    high = int.from_bytes(data[field_offset + 2:field_offset + 4], "little")
    for half in (low, high):
        borrow = 1 if total < half else 0
        total = (total - half - borrow) & 0xFFFF
    return (total + len(data)) & 0xFFFFFFFF


def reference_rich_key(prefix: bytes, entries: Sequence[Tuple[int, int, int]]) -> int:
    """Rich header checksum from the published description (ntcore 'Microsoft's Rich Signature')."""
    def rol(value: int, count: int) -> int:
        count &= 31
        return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF if count else value

    checksum = len(prefix)
    for index, byte in enumerate(prefix):
        if index in (0x3C, 0x3D, 0x3E, 0x3F):
            continue
        checksum = (checksum + rol(byte, index)) & 0xFFFFFFFF
    for tool, build, count in entries:
        checksum = (checksum + rol((tool << 16) | build, count)) & 0xFFFFFFFF
    return checksum


def encode_rich(prefix: bytes, entries: Sequence[Tuple[int, int, int]], key: Optional[int] = None) -> bytes:
    """Rich header bytes for ``entries`` placed directly after ``prefix`` (key computed unless given)."""
    if key is None:
        key = reference_rich_key(prefix, entries)
    words = [0x536E6144 ^ key, key, key, key]
    for tool, build, count in entries:
        words += [((tool << 16) | build) ^ key, count ^ key]
    return struct.pack(f"<{len(words)}I", *words) + b"Rich" + struct.pack("<I", key)


@dataclass
class SectionSpec:
    name: bytes
    data: bytes = b""
    characteristics: int = SCN_CODE
    virtual_size: Optional[int] = None
    raw_size: Optional[int] = None
    virtual_address: Optional[int] = None
    raw_pointer: Optional[int] = None


@dataclass
class BuiltPE:
    """The image plus the offsets tests need to patch it."""

    data: bytearray
    e_lfanew: int
    coff: int
    optional: int
    directories: int
    section_table: int
    section_rvas: List[int]
    section_raw: List[int]
    image_base: int
    entry_rva: int
    rva_of: Dict[str, int] = field(default_factory=dict)
    raw_of: Dict[str, int] = field(default_factory=dict)
    checksum_offset: int = 0

    def bytes(self) -> bytes:
        return bytes(self.data)

    def u16(self, offset: int, value: int) -> "BuiltPE":
        struct.pack_into("<H", self.data, offset, value)
        return self

    def u32(self, offset: int, value: int) -> "BuiltPE":
        struct.pack_into("<I", self.data, offset, value)
        return self

    def u64(self, offset: int, value: int) -> "BuiltPE":
        struct.pack_into("<Q", self.data, offset, value)
        return self

    def section_header(self, index: int) -> int:
        return self.section_table + 40 * index

    def directory(self, index: int) -> int:
        return self.directories + 8 * index


@dataclass
class PEBuilder:
    pe32_plus: bool = False
    dll: bool = False
    machine: Optional[int] = None
    timestamp: int = 0x65A0B2C0  # 2024-01-12, after the release of the default linker 14.29
    characteristics: Optional[int] = None
    image_base: Optional[int] = None
    linker: Tuple[int, int] = (14, 29)
    subsystem: int = 3
    dll_characteristics: int = 0x8160
    section_alignment: int = 0x1000
    file_alignment: int = 0x200
    number_of_rva_and_sizes: int = 16
    checksum: Union[None, int, str] = None
    sections: List[SectionSpec] = field(default_factory=lambda: [SectionSpec(b".text", b"\xc3" + b"\x90" * 63)])
    entry: Tuple[int, int] = (0, 0)
    entry_rva: Optional[int] = None
    imports: List[Tuple[str, List[Import]]] = field(default_factory=list)
    import_ilt: bool = True
    tls_callbacks: Optional[List[int]] = None
    tls_callbacks_va: Optional[int] = None
    pdb_path: Optional[str] = None
    repro: bool = False
    debug_timestamp: Optional[int] = None
    clr: bool = False
    rich: Optional[List[Tuple[int, int, int]]] = None
    rich_key: Optional[int] = None
    dos_stub: bytes = DOS_STUB
    overlay: bytes = b""
    certificate: bytes = b""
    symbol_table: Optional[Tuple[int, bytes]] = None
    directories: Dict[int, Tuple[int, int]] = field(default_factory=dict)
    size_of_image: Optional[int] = None
    clr_flags: int = 1
    clr_cb: int = 0x48
    clr_streams: Optional[List[Tuple[str, bytes]]] = None
    clr_strings: List[str] = field(default_factory=list)
    clr_user_strings: List[str] = field(default_factory=list)
    clr_metadata: Optional[bytes] = None
    relocations: bool = False
    exports: Optional[List[Export]] = None
    export_name: str = "sample.dll"
    export_timestamp: Optional[int] = None
    resources: Optional[List[Tuple[ResourceKey, ResourceKey, int, bytes]]] = None
    resource_timestamp: int = 0
    delay_imports: List[Tuple[str, List[Import]]] = field(default_factory=list)
    delay_legacy: bool = False
    load_config: Optional[Dict[str, int]] = None

    # -- generated sections ---------------------------------------------------

    def _import_section(self, base: int) -> Tuple[bytes, int, int, int, int]:
        """(content, directory rva, directory size, iat rva, iat size) for the import table at ``base``."""
        pointer = 8 if self.pe32_plus else 4
        flag = 1 << (63 if self.pe32_plus else 31)
        count = len(self.imports)
        descriptors = 20 * (count + 1)
        tables = [pointer * (len(functions) + 1) for _, functions in self.imports]
        ilt_start = descriptors
        iat_start = ilt_start + (sum(tables) if self.import_ilt else 0)
        names_start = iat_start + sum(tables)
        blob = bytearray()
        hint_name: List[List[Optional[int]]] = []
        for _, functions in self.imports:
            positions: List[Optional[int]] = []
            for function in functions:
                if isinstance(function, int):
                    positions.append(None)
                else:
                    if (names_start + len(blob)) % 2:
                        blob += b"\x00"
                    positions.append(names_start + len(blob))
                    blob += struct.pack("<H", 0) + function.encode("latin-1") + b"\x00"
            hint_name.append(positions)
        dll_names: List[int] = []
        for dll, _ in self.imports:
            dll_names.append(names_start + len(blob))
            blob += dll.encode("latin-1") + b"\x00"
        content = bytearray(names_start) + blob
        ilt = ilt_start
        iat = iat_start
        for index, ((_, functions), size) in enumerate(zip(self.imports, tables)):
            values = []
            for function, position in zip(functions, hint_name[index]):
                values.append((flag | function) if isinstance(function, int) else base + position)
            fmt = "<Q" if self.pe32_plus else "<I"
            for slot, value in enumerate(values + [0]):
                if self.import_ilt:
                    struct.pack_into(fmt, content, ilt + slot * pointer, value)
                struct.pack_into(fmt, content, iat + slot * pointer, value)
            struct.pack_into(
                "<IIIII", content, 20 * index,
                base + ilt if self.import_ilt else 0, 0, 0, base + dll_names[index], base + iat,
            )
            ilt += size
            iat += size
        return bytes(content), base, descriptors, base + iat_start, sum(tables)

    def _tls_section(self, base: int, image_base: int) -> Tuple[bytes, int, int]:
        pointer = 8 if self.pe32_plus else 4
        directory = 40 if self.pe32_plus else 24
        callbacks = list(self.tls_callbacks or [])
        array = directory
        index_at = array + pointer * (len(callbacks) + 1)
        template = index_at + 4
        content = bytearray(template + 8)
        callbacks_va = image_base + base + array if self.tls_callbacks_va is None else self.tls_callbacks_va
        values = (image_base + base + template, image_base + base + template + 8, image_base + base + index_at,
                  callbacks_va, 0, 0)
        struct.pack_into("<QQQQII" if self.pe32_plus else "<IIIIII", content, 0, *values)
        fmt = "<Q" if self.pe32_plus else "<I"
        for slot, rva in enumerate(callbacks + [None]):
            struct.pack_into(fmt, content, array + slot * pointer, 0 if rva is None else image_base + rva)
        return bytes(content), base, directory

    def _debug_section(self, base: int, raw: int) -> Tuple[bytes, int, int]:
        entries = []
        if self.pdb_path is not None:
            entries.append(2)
        if self.repro:
            entries.append(16)
        directory = 28 * len(entries)
        content = bytearray(directory)
        stamp = self.timestamp if self.debug_timestamp is None else self.debug_timestamp
        for slot, kind in enumerate(entries):
            data = b""
            if kind == 2:
                data = b"RSDS" + bytes(range(16)) + struct.pack("<I", 1) + self.pdb_path.encode("utf-8") + b"\x00"
            position = len(content)
            content += data
            struct.pack_into("<IIHHIIII", content, 28 * slot, 0, stamp, 0, 0, kind, len(data),
                             base + position if data else 0, raw + position if data else 0)
        return bytes(content), base, directory

    def _clr_section(self, base: int) -> Tuple[bytes, int, int]:
        metadata = self.clr_metadata
        if metadata is None:
            streams = self.clr_streams if self.clr_streams is not None else default_clr_streams(
                self.clr_strings, self.clr_user_strings)
            metadata = metadata_root(streams)
        header = struct.pack("<IHHIIII", self.clr_cb, 2, 5, base + 72, len(metadata), self.clr_flags, 0x06000001)
        header += b"\x00" * (72 - len(header))
        return header + metadata, base, 72

    def _export_section(self, base: int, default_rva: int) -> Tuple[bytes, int, int]:
        items: List[Tuple[str, Union[int, str]]] = []
        for item in self.exports or []:
            items.append((item, default_rva) if isinstance(item, str) else item)
        count = len(items)
        eat = 40
        names = eat + 4 * count
        ordinals = names + 4 * count
        strings = ordinals + 2 * count
        blob = bytearray()
        dll_name = strings
        blob += self.export_name.encode("latin-1") + b"\x00"
        name_rvas: List[int] = []
        forwarders: Dict[int, int] = {}
        for index, (name, target) in enumerate(items):
            name_rvas.append(strings + len(blob))
            blob += name.encode("latin-1") + b"\x00"
            if isinstance(target, str):
                forwarders[index] = strings + len(blob)
                blob += target.encode("latin-1") + b"\x00"
        content = bytearray(strings) + blob
        size = len(content)
        stamp = self.timestamp if self.export_timestamp is None else self.export_timestamp
        struct.pack_into("<IIHHIIIIIII", content, 0, 0, stamp, 0, 0, base + dll_name, 1, count, count,
                         base + eat, base + names, base + ordinals)
        order = sorted(range(count), key=lambda index: items[index][0])
        for slot, index in enumerate(order):
            struct.pack_into("<I", content, names + 4 * slot, base + name_rvas[index])
            struct.pack_into("<H", content, ordinals + 2 * slot, index)
        for index, (_, target) in enumerate(items):
            value = base + forwarders[index] if index in forwarders else int(target)  # type: ignore[arg-type]
            struct.pack_into("<I", content, eat + 4 * index, value)
        return bytes(content), base, size

    def _resource_section(self, base: int) -> Tuple[bytes, int, int]:
        tree: Dict[ResourceKey, Dict[ResourceKey, List[Tuple[int, bytes]]]] = {}
        for kind, name, language, payload in self.resources or []:
            tree.setdefault(kind, {}).setdefault(name, []).append((language, payload))

        def ordered(keys):
            named = sorted(key for key in keys if isinstance(key, str))
            numbered = sorted(key for key in keys if isinstance(key, int))
            return named + numbered

        position = 16 + 8 * len(tree)
        type_dirs: Dict[ResourceKey, int] = {}
        name_dirs: Dict[Tuple[ResourceKey, ResourceKey], int] = {}
        for kind in ordered(tree):
            type_dirs[kind] = position
            position += 16 + 8 * len(tree[kind])
        for kind in ordered(tree):
            for name in ordered(tree[kind]):
                name_dirs[(kind, name)] = position
                position += 16 + 8 * len(tree[kind][name])
        leaves: Dict[Tuple[ResourceKey, ResourceKey, int], int] = {}
        for kind in ordered(tree):
            for name in ordered(tree[kind]):
                for language, _ in tree[kind][name]:
                    leaves[(kind, name, language)] = position
                    position += 16
        string_at: Dict[str, int] = {}
        for key in [key for kind in tree for key in [kind, *tree[kind]] if isinstance(key, str)]:
            if key not in string_at:
                string_at[key] = position
                position += 2 + 2 * len(key)
        position += -position % 4
        data_at: Dict[Tuple[ResourceKey, ResourceKey, int], int] = {}
        for kind in ordered(tree):
            for name in ordered(tree[kind]):
                for language, payload in tree[kind][name]:
                    data_at[(kind, name, language)] = position
                    position += len(payload) + (-len(payload) % 4)
        content = bytearray(position)

        def directory(offset, keys, target):
            named = [key for key in keys if isinstance(key, str)]
            struct.pack_into("<IIHHHH", content, offset, 0, self.resource_timestamp, 0, 0, len(named),
                             len(keys) - len(named))
            for slot, key in enumerate(keys):
                name_field = (0x80000000 | string_at[key]) if isinstance(key, str) else key
                struct.pack_into("<II", content, offset + 16 + 8 * slot, name_field, target(key))

        directory(0, ordered(tree), lambda kind: 0x80000000 | type_dirs[kind])
        for kind in ordered(tree):
            directory(type_dirs[kind], ordered(tree[kind]),
                      lambda name, kind=kind: 0x80000000 | name_dirs[(kind, name)])
            for name in ordered(tree[kind]):
                languages = [language for language, _ in tree[kind][name]]
                directory(name_dirs[(kind, name)], languages,
                          lambda language, kind=kind, name=name: leaves[(kind, name, language)])
                for language, payload in tree[kind][name]:
                    leaf = leaves[(kind, name, language)]
                    data = data_at[(kind, name, language)]
                    struct.pack_into("<IIII", content, leaf, base + data, len(payload), 0, 0)
                    content[data:data + len(payload)] = payload
        for key, offset in string_at.items():
            struct.pack_into("<H", content, offset, len(key))
            content[offset + 2:offset + 2 + 2 * len(key)] = key.encode("utf-16-le")
        return bytes(content), base, position

    def _delay_section(self, base: int, image_base: int) -> Tuple[bytes, int, int]:
        pointer = 8 if self.pe32_plus else 4
        flag = 1 << (63 if self.pe32_plus else 31)
        adjust = image_base if self.delay_legacy else 0
        count = len(self.delay_imports)
        tables = [pointer * (len(functions) + 1) for _, functions in self.delay_imports]
        int_start = 32 * (count + 1)
        iat_start = int_start + sum(tables)
        names_start = iat_start + sum(tables)
        blob = bytearray()
        positions: List[List[Optional[int]]] = []
        for _, functions in self.delay_imports:
            row: List[Optional[int]] = []
            for function in functions:
                if isinstance(function, int):
                    row.append(None)
                else:
                    if (names_start + len(blob)) % 2:
                        blob += b"\x00"
                    row.append(names_start + len(blob))
                    blob += struct.pack("<H", 0) + function.encode("latin-1") + b"\x00"
            positions.append(row)
        dll_names = []
        for dll, _ in self.delay_imports:
            dll_names.append(names_start + len(blob))
            blob += dll.encode("latin-1") + b"\x00"
        content = bytearray(names_start) + blob
        fmt = "<Q" if self.pe32_plus else "<I"
        name_table = int_start
        address_table = iat_start
        for index, ((_, functions), size) in enumerate(zip(self.delay_imports, tables)):
            for slot, (function, position) in enumerate(zip(functions, positions[index])):
                value = (flag | function) if isinstance(function, int) else adjust + base + position
                struct.pack_into(fmt, content, name_table + slot * pointer, value)
                struct.pack_into(fmt, content, address_table + slot * pointer, image_base + base)
            struct.pack_into("<IIIIIIII", content, 32 * index, 0 if self.delay_legacy else 1,
                             adjust + base + dll_names[index], 0, adjust + base + address_table,
                             adjust + base + name_table, 0, 0, 0)
            name_table += size
            address_table += size
        return bytes(content), base, 32 * (count + 1)

    @staticmethod
    def _reloc_section(page: int) -> Tuple[bytes, int]:
        block = struct.pack("<IIHH", page, 12, (3 << 12) | 0x10, 0)
        return block, len(block)

    def _load_config_section(self, base: int) -> Tuple[bytes, int, int]:
        values = dict(self.load_config or {})
        size = values.pop("size", 0x94 if self.pe32_plus else 0x5C)
        directory_size = values.pop("directory_size", size)
        content = bytearray(max(size, 4) + 8)
        struct.pack_into("<I", content, 0, size)
        layout = {
            "security_cookie": (0x58, 0x3C, True), "se_handler_table": (0x60, 0x40, True),
            "se_handler_count": (0x68, 0x44, True), "guard_cf_function_table": (0x80, 0x50, True),
            "guard_cf_function_count": (0x88, 0x54, True), "guard_flags": (0x90, 0x58, False),
        }
        for name, value in values.items():
            offset64, offset32, pointer = layout[name]
            offset = offset64 if self.pe32_plus else offset32
            if offset + 8 <= len(content):
                struct.pack_into("<Q" if pointer and self.pe32_plus else "<I", content, offset, value)
        return bytes(content[:max(size, 4)]), base, directory_size

    # -- layout ---------------------------------------------------------------

    def build(self) -> BuiltPE:
        image_base = self.image_base
        if image_base is None:
            image_base = (0x180000000 if self.dll else 0x140000000) if self.pe32_plus else (0x10000000 if self.dll else 0x400000)
        machine = self.machine if self.machine is not None else (0x8664 if self.pe32_plus else 0x14C)
        characteristics = self.characteristics
        if characteristics is None:
            characteristics = (0x0022 if self.pe32_plus else 0x0102) | (0x2000 if self.dll else 0)

        # DOS header, stub and Rich header
        head = bytearray(64)
        head[0:2] = b"MZ"
        struct.pack_into("<HHHHHHHHH", head, 2, 0x90, 3, 0, 4, 0, 0xFFFF, 0, 0xB8, 0)
        struct.pack_into("<H", head, 0x18, 0x40)
        head += self.dos_stub
        if self.rich is not None:
            placeholder = bytearray(head)
            struct.pack_into("<I", placeholder, 0x3C, 0)
            head += encode_rich(bytes(placeholder), self.rich, self.rich_key)
        e_lfanew = align(len(head), 8)
        head += b"\x00" * (e_lfanew - len(head))
        struct.pack_into("<I", head, 0x3C, e_lfanew)

        optional_size = (112 if self.pe32_plus else 96) + 8 * self.number_of_rva_and_sizes
        coff = e_lfanew + 4
        optional = coff + 20
        section_table = optional + optional_size

        specs = list(self.sections)
        generated: List[str] = []
        if self.imports:
            specs.append(SectionSpec(b".idata", b"", SCN_DATA))
            generated.append("idata")
        if self.tls_callbacks is not None or self.tls_callbacks_va is not None:
            specs.append(SectionSpec(b".tls", b"", SCN_DATA))
            generated.append("tls")
        if self.pdb_path is not None or self.repro:
            specs.append(SectionSpec(b".debug", b"", SCN_RDATA))
            generated.append("debug")
        if self.clr:
            specs.append(SectionSpec(b".clr", b"", SCN_RDATA))
            generated.append("clr")
        if self.exports is not None:
            specs.append(SectionSpec(b".edata", b"", SCN_RDATA))
            generated.append("edata")
        if self.resources is not None:
            specs.append(SectionSpec(b".rsrc", b"", SCN_RDATA))
            generated.append("rsrc")
        if self.delay_imports:
            specs.append(SectionSpec(b".didat", b"", SCN_DATA))
            generated.append("didat")
        if self.load_config is not None:
            specs.append(SectionSpec(b".cfg", b"", SCN_RDATA))
            generated.append("cfg")
        if self.relocations:
            specs.append(SectionSpec(b".reloc", b"", 0x42000040))
            generated.append("reloc")
        user_count = len(self.sections)
        size_of_headers = align(section_table + 40 * len(specs), self.file_alignment)

        # first pass: sizes of generated content
        sizes = {
            "idata": len(self._import_section(0)[0]) if self.imports else 0,
            "tls": len(self._tls_section(0, image_base)[0]) if "tls" in generated else 0,
            "debug": len(self._debug_section(0, 0)[0]) if "debug" in generated else 0,
            "clr": len(self._clr_section(0)[0]) if self.clr else 0,
            "edata": len(self._export_section(0, 0)[0]) if self.exports is not None else 0,
            "rsrc": len(self._resource_section(0)[0]) if self.resources is not None else 0,
            "didat": len(self._delay_section(0, image_base)[0]) if self.delay_imports else 0,
            "cfg": len(self._load_config_section(0)[0]) if self.load_config is not None else 0,
            "reloc": 12,
        }
        contents: List[bytes] = [spec.data for spec in specs]
        for position, kind in enumerate(generated):
            contents[user_count + position] = b"\x00" * sizes[kind]

        rvas: List[int] = []
        raws: List[int] = []
        vsizes: List[int] = []
        rsizes: List[int] = []
        next_rva = align(size_of_headers, self.section_alignment)
        next_raw = size_of_headers
        for spec, content in zip(specs, contents):
            rva = spec.virtual_address if spec.virtual_address is not None else next_rva
            vsize = spec.virtual_size if spec.virtual_size is not None else max(len(content), 1)
            rsize = spec.raw_size if spec.raw_size is not None else align(len(content), self.file_alignment)
            raw = spec.raw_pointer if spec.raw_pointer is not None else (next_raw if rsize else 0)
            rvas.append(rva)
            raws.append(raw)
            vsizes.append(vsize)
            rsizes.append(rsize)
            next_rva = max(next_rva, align(rva + max(vsize, 1), self.section_alignment))
            if rsize and spec.raw_pointer is None:
                next_raw = raw + rsize

        # second pass: generated content at its final addresses
        built_dirs: Dict[int, Tuple[int, int]] = {}
        rva_of: Dict[str, int] = {}
        raw_of: Dict[str, int] = {}
        for position, kind in enumerate(generated):
            slot = user_count + position
            rva_of[kind] = rvas[slot]
            raw_of[kind] = raws[slot]
            if kind == "idata":
                content, rva, size, iat_rva, iat_size = self._import_section(rvas[slot])
                built_dirs[1] = (rva, size)
                built_dirs[12] = (iat_rva, iat_size)
            elif kind == "tls":
                content, rva, size = self._tls_section(rvas[slot], image_base)
                built_dirs[9] = (rva, size)
            elif kind == "debug":
                content, rva, size = self._debug_section(rvas[slot], raws[slot])
                built_dirs[6] = (rva, size)
            elif kind == "clr":
                content, rva, size = self._clr_section(rvas[slot])
                built_dirs[14] = (rva, size)
            elif kind == "edata":
                content, rva, size = self._export_section(rvas[slot], rvas[0])
                built_dirs[0] = (rva, size)
            elif kind == "rsrc":
                content, rva, size = self._resource_section(rvas[slot])
                built_dirs[2] = (rva, size)
            elif kind == "didat":
                content, rva, size = self._delay_section(rvas[slot], image_base)
                built_dirs[13] = (rva, size)
            elif kind == "cfg":
                content, rva, size = self._load_config_section(rvas[slot])
                built_dirs[10] = (rva, size)
            else:
                content, size = self._reloc_section(rvas[0])
                built_dirs[5] = (rvas[slot], size)
            contents[slot] = content

        entry_rva = self.entry_rva if self.entry_rva is not None else rvas[self.entry[0]] + self.entry[1] if specs else 0
        size_of_image = self.size_of_image
        if size_of_image is None:
            size_of_image = align(max([rva + vsize for rva, vsize in zip(rvas, vsizes)] + [size_of_headers]),
                                  self.section_alignment)

        image_end = max([size_of_headers] + [raw + rsize for raw, rsize in zip(raws, rsizes) if rsize])
        data = bytearray(image_end)
        data[:len(head)] = head
        data[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
        symbol_pointer = 0
        symbol_count = 0
        tail = bytearray()
        if self.symbol_table is not None:
            symbol_count, table = self.symbol_table
            symbol_pointer = image_end
            tail += table
        overlay_start = image_end + len(tail)
        tail += self.overlay
        if self.certificate:
            while (image_end + len(tail)) % 8:
                tail += b"\x00"
            built_dirs[4] = (image_end + len(tail), len(self.certificate))
            tail += self.certificate
        struct.pack_into("<HHIIIHH", data, coff, machine, len(specs), self.timestamp, symbol_pointer, symbol_count,
                         optional_size, characteristics)
        major, minor = self.linker
        code_size = sum(rsize for spec, rsize in zip(specs, rsizes) if spec.characteristics & 0x20)
        data_size = sum(rsize for spec, rsize in zip(specs, rsizes) if spec.characteristics & 0x40)
        bss_size = sum(align(vsize, self.file_alignment) for spec, vsize in zip(specs, vsizes)
                       if spec.characteristics & 0x80)
        code_base = next((rva for spec, rva in zip(specs, rvas) if spec.characteristics & 0x20),
                         rvas[0] if rvas else 0)
        if self.pe32_plus:
            struct.pack_into(
                "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", data, optional,
                0x20B, major, minor, code_size, data_size, bss_size, entry_rva, code_base, image_base,
                self.section_alignment, self.file_alignment, 6, 0, 0, 0, 6, 0, 0, size_of_image, size_of_headers,
                0, self.subsystem, self.dll_characteristics, 0x100000, 0x1000, 0x100000, 0x1000, 0,
                self.number_of_rva_and_sizes,
            )
        else:
            struct.pack_into(
                "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", data, optional,
                0x10B, major, minor, code_size, data_size, bss_size, entry_rva, code_base, 0, image_base,
                self.section_alignment, self.file_alignment, 6, 0, 0, 0, 6, 0, 0, size_of_image, size_of_headers,
                0, self.subsystem, self.dll_characteristics, 0x100000, 0x1000, 0x100000, 0x1000, 0,
                self.number_of_rva_and_sizes,
            )
        directories = optional + (112 if self.pe32_plus else 96)
        merged = dict(built_dirs)
        merged.update(self.directories)
        for index, (rva, size) in merged.items():
            if index < self.number_of_rva_and_sizes:
                struct.pack_into("<II", data, directories + 8 * index, rva, size)
        for index, (spec, rva, raw, vsize, rsize) in enumerate(zip(specs, rvas, raws, vsizes, rsizes)):
            struct.pack_into("<8sIIIIIIHHI", data, section_table + 40 * index, spec.name.ljust(8, b"\x00")[:8],
                             vsize, rva, rsize, raw, 0, 0, 0, 0, spec.characteristics)
        for raw, rsize, content in zip(raws, rsizes, contents):
            if rsize and raw < len(data):
                chunk = content[:rsize]
                data[raw:raw + len(chunk)] = chunk
        data += tail
        checksum_offset = optional + 64
        if self.checksum == "auto":
            struct.pack_into("<I", data, checksum_offset, reference_pe_checksum(bytes(data), checksum_offset))
        elif isinstance(self.checksum, int):
            struct.pack_into("<I", data, checksum_offset, self.checksum)
        rva_of["overlay"] = overlay_start
        return BuiltPE(
            data=data, e_lfanew=e_lfanew, coff=coff, optional=optional, directories=directories,
            section_table=section_table, section_rvas=rvas, section_raw=raws, image_base=image_base,
            entry_rva=entry_rva, rva_of=rva_of, raw_of=raw_of, checksum_offset=checksum_offset,
        )


def simple_pe(**options) -> bytes:
    """Bytes of a small valid image (see :class:`PEBuilder` for the options)."""
    return PEBuilder(**options).build().bytes()
