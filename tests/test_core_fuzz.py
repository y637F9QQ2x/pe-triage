"""Seeded robustness tests: every parser sees thousands of mutated inputs.

Each test uses ``random.Random(42)`` (plus a per-test offset where several
streams are needed), so failures are reproducible.  Parsers may succeed or
raise :class:`ParseError`; any other exception fails the test with the
iteration number.
"""

from __future__ import annotations

import json
import math
import random
import struct
from typing import Callable, List

import pytest

from pe_builder import (
    SCN_BSS,
    SCN_DATA,
    SCN_RWX,
    BuiltPE,
    PEBuilder,
    SectionSpec,
    manifest_blob,
    version_info_blob,
    win_certificate,
)
from pe_triage.core.anomalies import SEVERITIES, score_anomalies
from pe_triage.core.annotate import COMMENT_PREFIX, merge_comment, strip_comment
from pe_triage.core.checksum import checksum_field_offset, compute_pe_checksum
from pe_triage.core.entropy import section_entropy, shannon_entropy
from pe_triage.core.errors import ParseError
from pe_triage.core.imphash import compute_imphash
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.reader import ByteReader
from pe_triage.core.render import render_markdown, render_text, summary_line
from pe_triage.core.report import triage
from pe_triage.core.rich_header import parse_rich_header
from pe_triage.core.serialize import (
    TriageState,
    report_from_json,
    report_to_json,
    state_from_json,
    state_to_json,
)
from pe_triage.core.patterns import BytePattern
from pe_triage.core.signatures import detect_packer_compiler
from pe_triage.core.tls import find_tls_callbacks, parse_tls_directory

SEED = 42
NOW = 1_800_000_000
INTERESTING = (0, 1, 2, 3, 4, 7, 8, 0x10, 0x3F, 0x40, 0x7F, 0x80, 0xFF, 0x100, 0x1FF, 0x200, 0xFFF, 0x1000,
               0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)


def _corpus() -> List[BuiltPE]:
    strings = struct.pack("<I", 20) + b".debug_info\x00\x00\x00\x00\x00"
    return [
        PEBuilder(imports=[("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress", 5]), ("ws2_32.dll", [23, "connect"])],
                  tls_callbacks=[0x1000, 0x1004], rich=[(0x104, 30148, 12), (0x1, 0, 7)], pdb_path="a.pdb",
                  overlay=b"OVERLAY" * 4, certificate=b"\x30" * 32, checksum="auto").build(),
        PEBuilder(pe32_plus=True, dll=True, imports=[("mscoree.dll", ["_CorDllMain"]), ("USER32.dll", ["MessageBoxW"])],
                  tls_callbacks=[0x1000], clr=True, repro=True).build(),
        PEBuilder(sections=[SectionSpec(b"UPX0", b"", SCN_RWX, virtual_size=0x3000, raw_size=0),
                            SectionSpec(b"UPX1", b"\xb8MYPK\x50\xc3\x90" + bytes(range(200)), SCN_RWX),
                            SectionSpec(b"/4", b"dbg", SCN_DATA), SectionSpec(b".bss", b"", SCN_BSS, virtual_size=0x100,
                                                                                 raw_size=0)],
                  entry=(1, 0), imports=[("KERNEL32.dll", ["ExitProcess"])], symbol_table=(1, b"\x00" * 18 + strings)).build(),
        PEBuilder(dll=True, exports=["Run", ("Fwd", "KERNEL32.Sleep")], delay_imports=[("USER32.dll", ["MessageBoxW", 7])],
                  resources=[(16, 1, 1033, version_info_blob([("OriginalFilename", "x.dll")])), (10, "BLOB", 0, b"MZ" * 40),
                             (24, 1, 1033, manifest_blob())],
                  load_config=dict(guard_flags=0x100, security_cookie=0x10001000), relocations=True,
                  rich=[(0x102, 30133, 1)],
                  sections=[SectionSpec(b".text", b"\xe9\xfb\x0f\x00\x00" + b"\xcc" * 16),
                            SectionSpec(b".stub", b"\x60" * 32, SCN_RWX)],
                  certificate=win_certificate(32, extra=b"tail"), overlay=b"PK\x03\x04" + b"\x00" * 16).build(),
        PEBuilder(clr=True, clr_strings=["ConfusedByAttribute"], imports=[("mscoree.dll", ["_CorExeMain"])]).build(),
    ]


def _field_offsets(built: BuiltPE) -> List[tuple]:
    """(offset, width) of header fields worth corrupting."""
    plus = struct.unpack_from("<H", built.data, built.optional)[0] == 0x20B
    fields = [(0x3C, 4), (built.coff + 2, 2), (built.coff + 16, 2), (built.optional, 2), (built.optional + 16, 4),
              (built.optional + 56, 4), (built.optional + 60, 4), (built.optional + (108 if plus else 92), 4),
              (built.optional + 32, 4), (built.optional + 36, 4), (built.coff + 8, 4), (built.coff + 12, 4)]
    fields += [(built.directories + 8 * index + part, 4) for index in range(16) for part in (0, 4)]
    for index in range(len(built.section_rvas)):
        header = built.section_header(index)
        fields += [(header + part, 4) for part in (8, 12, 16, 20, 36)]
    for name in ("idata", "tls", "debug", "edata", "rsrc", "didat", "cfg", "clr", "reloc"):
        if name in built.raw_of:
            base = built.raw_of[name]
            fields += [(base + part, 4) for part in range(0, 48, 4)]
    return [(offset, width) for offset, width in fields if offset + width <= len(built.data)]


def _mutate(rng: random.Random, built: BuiltPE, fields: List[tuple]) -> bytes:
    data = bytearray(built.data)
    for _ in range(rng.randint(1, 3)):
        choice = rng.randrange(7)
        if choice == 0 and data:
            for _ in range(rng.randint(1, 8)):
                position = rng.randrange(len(data))
                data[position] ^= 1 << rng.randrange(8)
        elif choice == 1 and data:
            position = rng.randrange(len(data))
            data[position:position + rng.randint(1, 16)] = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 16)))
        elif choice == 2:
            del data[rng.randrange(len(data) + 1):]
        elif choice == 3:
            position = rng.randrange(len(data) + 1)
            data[position:position] = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 64)))
        elif choice == 4 and data:
            start = rng.randrange(len(data))
            del data[start:start + rng.randint(1, 128)]
        elif choice == 5 and fields:
            offset, width = rng.choice(fields)
            value = rng.choice(INTERESTING + (rng.getrandbits(32), len(data), len(data) - 4, len(data) + 4))
            if offset + width <= len(data):
                data[offset:offset + width] = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
        elif data:
            start = rng.randrange(len(data))
            chunk = data[start:start + rng.randint(1, 256)]
            target = rng.randrange(len(data))
            data[target:target + len(chunk)] = chunk
    return bytes(data)


def _guard(iteration: int, action: Callable[[], object]) -> object:
    try:
        return action()
    except ParseError:
        raise
    except Exception as exc:  # pragma: no cover - only reached on a bug
        pytest.fail(f"iteration {iteration}: {type(exc).__name__}: {exc}")


def _exercise(info, data: bytes, rng: random.Random) -> None:
    compute_imphash(info.import_tuples())
    for _ in range(4):
        rva = rng.choice((0, 1, info.entry_point, rng.getrandbits(32), rng.randrange(0x10000)))
        offset = info.rva_to_offset(rva)
        assert offset is None or 0 <= offset < len(data)
        info.section_for_rva(rva)
    callbacks = find_tls_callbacks(data, info)
    assert all(isinstance(value, int) and value > 0 for value in callbacks)
    try:
        parse_tls_directory(data, info)
    except ParseError:
        pass
    assert all(0.0 <= value <= 8.0 for _, value in section_entropy(data, info.sections))
    detections = detect_packer_compiler(info, data)
    assert all(0.0 < item.confidence <= 0.99 for item in detections)
    found = score_anomalies(info, data, now=NOW)
    assert all(item.severity in SEVERITIES for item in found)
    try:
        compute_pe_checksum(data, checksum_field_offset(info.e_lfanew))
    except ParseError:
        pass


def test_fuzz_parse_pe_with_mutated_images():
    rng = random.Random(SEED)
    corpus = _corpus()
    fields = [_field_offsets(built) for built in corpus]
    parsed = 0
    for iteration in range(3000):
        index = rng.randrange(len(corpus))
        data = _mutate(rng, corpus[index], fields[index])
        try:
            info = _guard(iteration, lambda: parse_pe(data))
        except ParseError:
            continue
        parsed += 1
        assert _guard(iteration, lambda: parse_pe(data)) == info  # deterministic
        _guard(iteration, lambda: _exercise(info, data, rng))
    assert parsed > 1000  # most mutations keep a parseable image


def test_fuzz_parse_pe_with_random_headers():
    rng = random.Random(SEED + 1)
    for iteration in range(2000):
        size = rng.randint(0, 1024)
        data = bytearray(rng.getrandbits(8) for _ in range(size))
        if size >= 0x40 and rng.random() < 0.8:
            data[0:2] = b"MZ"
            e_lfanew = rng.randrange(0x40, max(0x41, size - 4)) if size > 0x44 else 0x40
            struct.pack_into("<I", data, 0x3C, e_lfanew)
            if e_lfanew + 4 <= size and rng.random() < 0.8:
                data[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
                if e_lfanew + 26 <= size and rng.random() < 0.7:
                    struct.pack_into("<H", data, e_lfanew + 24, rng.choice((0x10B, 0x20B)))
        blob = bytes(data)
        try:
            info = _guard(iteration, lambda: parse_pe(blob))
        except ParseError:
            continue
        _guard(iteration, lambda: _exercise(info, blob, rng))


def test_fuzz_rich_header():
    rng = random.Random(SEED + 2)
    base = _corpus()[0]
    end = base.e_lfanew
    for iteration in range(2500):
        data = bytearray(base.data[:end + 256])
        for _ in range(rng.randint(1, 6)):
            position = rng.randrange(0x3C, end)
            if rng.random() < 0.3:
                data[position:position + 4] = b"Rich"
            elif rng.random() < 0.2:
                struct.pack_into("<I", data, 0x3C, rng.choice((0, 0x40, 0x50, 0x88, end, len(data) * 2, 0xFFFFFFFF)))
            else:
                data[position] = rng.getrandbits(8)
        if rng.random() < 0.2:
            del data[rng.randrange(len(data)):]
        blob = bytes(data)
        try:
            header = _guard(iteration, lambda: parse_rich_header(blob))
        except ParseError:
            continue
        if header is not None:
            assert header.offset >= 0x40 and header.end <= len(blob)
            assert len(header.clear_data) == header.end - 8 - header.offset
            assert header.checksum_valid == (header.key == header.computed_checksum)


def test_fuzz_tls_directory():
    rng = random.Random(SEED + 3)
    corpus = [built for built in _corpus() if "tls" in built.raw_of]
    for iteration in range(2000):
        built = rng.choice(corpus)
        data = bytearray(built.data)
        tls = built.raw_of["tls"]
        for _ in range(rng.randint(1, 4)):
            offset = tls + 4 * rng.randrange(16)
            value = rng.choice(INTERESTING + (built.image_base + rng.randrange(0x5000), rng.getrandbits(32)))
            struct.pack_into("<I", data, offset, value & 0xFFFFFFFF)
        if rng.random() < 0.3:
            del data[rng.randrange(tls, len(data)):]
        blob = bytes(data)
        try:
            info = _guard(iteration, lambda: parse_pe(blob))
        except ParseError:
            continue
        callbacks = _guard(iteration, lambda: find_tls_callbacks(blob, info))
        assert len(callbacks) <= 256
        try:
            directory = _guard(iteration, lambda: parse_tls_directory(blob, info))
        except ParseError:
            continue
        if directory is not None:
            assert list(directory.callbacks) == callbacks


def test_fuzz_triage_end_to_end_and_report_round_trip():
    rng = random.Random(SEED + 4)
    corpus = _corpus()
    fields = [_field_offsets(built) for built in corpus]
    for iteration in range(2000):
        index = rng.randrange(len(corpus))
        data = _mutate(rng, corpus[index], fields[index])
        report = _guard(iteration, lambda: triage(data, "fuzz.exe", now=NOW))
        text = _guard(iteration, lambda: report_to_json(report))
        assert report_from_json(text) == report, iteration
        state = TriageState(report, (1, 2), (3,))
        assert state_from_json(state_to_json(state)) == state
        if iteration % 10 == 0:
            _guard(iteration, lambda: (render_markdown(report), render_text(report), summary_line(report)))


def _json_mutation(rng: random.Random, text: str) -> str:
    tokens = ['"', "{", "}", "[", "]", ",", ":", "null", "true", "1e999", "-1", "NaN", "\\u0000", "0.5", '"x"', "99999999999"]
    chars = list(text)
    for _ in range(rng.randint(1, 5)):
        choice = rng.randrange(4)
        position = rng.randrange(len(chars) + 1)
        if choice == 0 and chars:
            del chars[min(position, len(chars) - 1)]
        elif choice == 1:
            chars[position:position] = list(rng.choice(tokens))
        elif choice == 2 and chars:
            chars[min(position, len(chars) - 1)] = chr(rng.randrange(32, 127))
        else:
            del chars[position:]
    return "".join(chars)


def test_fuzz_report_and_state_json():
    rng = random.Random(SEED + 5)
    report = triage(_corpus()[0].bytes(), "sample.exe", now=NOW)
    report_text = report_to_json(report)
    state_text = state_to_json(TriageState(report, (1, 2), (3,)))
    accepted = 0
    for iteration in range(2500):
        candidate = _json_mutation(rng, report_text)
        try:
            _guard(iteration, lambda: report_from_json(candidate))
            accepted += 1
        except ParseError:
            pass
        candidate = _json_mutation(rng, state_text)
        try:
            _guard(iteration, lambda: state_from_json(candidate))
        except ParseError:
            pass
    assert accepted < 2500


def test_fuzz_structured_json_values():
    rng = random.Random(SEED + 6)
    report = triage(_corpus()[1].bytes(), "sample.dll", now=NOW)
    document = json.loads(report_to_json(report))
    values = [None, True, False, -1, 0, 1, 2 ** 64, 1.5, float(2 ** 70), "", "x" * 10, [], {}, [1], {"a": 1}]
    for iteration in range(2000):
        mutated = json.loads(json.dumps(document))
        target = mutated
        path = []
        for _ in range(rng.randint(1, 3)):
            if isinstance(target, dict) and target:
                key = rng.choice(sorted(target))
                path.append(key)
                if rng.random() < 0.5 or not isinstance(target[key], (dict, list)) or not target[key]:
                    target[key] = rng.choice(values)
                    break
                target = target[key]
            elif isinstance(target, list) and target:
                position = rng.randrange(len(target))
                if rng.random() < 0.5 or not isinstance(target[position], (dict, list)):
                    target[position] = rng.choice(values)
                    break
                target = target[position]
            else:
                break
        text = json.dumps(mutated)
        try:
            _guard(iteration, lambda: report_from_json(text))
        except ParseError:
            pass


def test_fuzz_imphash_inputs():
    rng = random.Random(SEED + 7)
    alphabet = "abcXYZ019._?@$()<>-# \u00e9\u0661\x00"
    dlls = ["kernel32.dll", "WS2_32.DLL", "oleaut32.dll", "wsock32.dll", "x.ocx", "y.sys", "", "a b.dll", "c:\\p\\q.dll"]
    for iteration in range(2000):
        imports = []
        for _ in range(rng.randint(0, 12)):
            dll = rng.choice(dlls) if rng.random() < 0.7 else "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
            if rng.random() < 0.3:
                function: object = rng.randrange(0x10000)
            elif rng.random() < 0.2:
                function = "#" + str(rng.randrange(0x20000))
            else:
                function = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 16)))
            imports.append((dll, function))
        value = _guard(iteration, lambda: compute_imphash(imports))
        assert value == "" if not imports else len(value) == 32


def test_fuzz_byte_reader():
    rng = random.Random(SEED + 8)
    reader = ByteReader(bytes(rng.getrandbits(8) for _ in range(300)))
    for iteration in range(3000):
        offset = rng.choice((-5, -1, 0, 1, 150, 296, 299, 300, 301, 10 ** 9, rng.randrange(-50, 400)))
        size = rng.choice((-1, 0, 1, 2, 4, 8, 64, 300, 10 ** 9, rng.randrange(-10, 400)))
        operation = rng.randrange(8)
        try:
            if operation == 0:
                reader.u8(offset)
            elif operation == 1:
                reader.u16(offset, big_endian=bool(size & 1))
            elif operation == 2:
                reader.u32(offset)
            elif operation == 3:
                reader.u64(offset, big_endian=True)
            elif operation == 4:
                assert len(reader.bytes_at(offset, size)) == size
            elif operation == 5:
                assert len(reader.read_upto(offset, size)) <= max(0, size)
            elif operation == 6:
                reader.cstring(offset, size)
            else:
                reader.cstring_upto(offset, size)
        except ParseError:
            pass
        except Exception as exc:  # pragma: no cover - only reached on a bug
            pytest.fail(f"iteration {iteration}: {type(exc).__name__}: {exc}")


def test_fuzz_byte_patterns():
    rng = random.Random(SEED + 9)
    tokens = ["??", "00", "ff", "AB", "?", "g0", "000", "", "zz", "7"]
    for iteration in range(2000):
        text = " ".join(rng.choice(tokens) for _ in range(rng.randint(0, 6)))
        try:
            pattern = _guard(iteration, lambda: BytePattern.parse(text))
        except ParseError:
            continue
        data = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 8)))
        pattern.matches(data, rng.randrange(-2, 10))


def test_fuzz_comment_merging():
    rng = random.Random(SEED + 10)
    pieces = ["user", COMMENT_PREFIX, " ", "\n", "\r\n", "x" * 600, "[PE", "Triage]", "\u00e9"]
    for _ in range(2000):
        existing = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 8)))
        line = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 6)))
        merged = merge_comment(existing, line)
        own = [item for item in merged.splitlines() if item.lstrip().startswith(COMMENT_PREFIX)]
        assert len(own) == 1 and merged.splitlines()[-1] == own[0]
        assert strip_comment(merged) == strip_comment(existing)
        assert COMMENT_PREFIX not in "".join(
            item for item in strip_comment(merged).splitlines() if item.lstrip().startswith(COMMENT_PREFIX)
        )


def test_fuzz_entropy_bounds():
    rng = random.Random(SEED + 11)
    for _ in range(2000):
        data = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 64)))
        value = shannon_entropy(data)
        assert 0.0 <= value <= 8.0
        assert value <= math.log2(max(1, len(data))) + 1e-9


def test_fuzz_version_info_manifests_and_signature_files():
    from pe_triage.core.resources import manifest_execution_level, parse_version_info
    from pe_triage.core.userdb import parse_user_database

    rng = random.Random(SEED + 12)
    base = version_info_blob([("CompanyName", "Example"), ("OriginalFilename", "x.exe")])
    for iteration in range(2000):
        data = bytearray(base)
        for _ in range(rng.randint(1, 6)):
            position = rng.randrange(len(data))
            data[position] = rng.getrandbits(8)
        if rng.random() < 0.3:
            del data[rng.randrange(len(data)):]
        info = _guard(iteration, lambda: parse_version_info(bytes(data)))
        assert len(info.strings) <= 64
        _guard(iteration, lambda: manifest_execution_level(bytes(data)))
    pieces = ["[", "]", "name", "signature", " = ", "ep_only", "true", "\n", "60", "??", "?0", "ZZ", "{", "}", '"', ";"]
    for iteration in range(2000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 40)))
        try:
            database = _guard(iteration, lambda: parse_user_database(text))
        except ParseError:
            continue
        assert all(signature.name for signature in database.signatures)


def _manifest_mutation(rng: random.Random, base: bytes) -> bytes:
    data = bytearray(base)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(6)
        if choice == 0 and data:  # bit flips
            for _ in range(rng.randint(1, 8)):
                position = rng.randrange(len(data))
                data[position] ^= 1 << rng.randrange(8)
        elif choice == 1 and data:  # truncation
            del data[rng.randrange(len(data)):]
        elif choice == 2:  # every '>' removed: the elements never end
            data = bytearray(bytes(data).replace(b">", b" "))
        elif choice == 3:  # repeated element names
            position = rng.randrange(len(data) + 1)
            data[position:position] = b"requestedExecutionLevel " * rng.randint(1, 400)
        elif choice == 4:  # attributes in odd places
            position = rng.randrange(len(data) + 1)
            data[position:position] = rng.choice((b"level='x'", b"uiAccess=\"true\"", b"Level", b"=", b"'", b"<"))
        else:  # random bytes
            position = rng.randrange(len(data) + 1)
            data[position:position] = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 32)))
    return bytes(data)


def test_fuzz_manifest_execution_levels():
    from pe_triage.core.resources import MAX_MANIFEST, manifest_execution_level

    rng = random.Random(SEED + 14)
    skeleton = manifest_blob("highestAvailable", "true")
    crafted = b"requestedExecutionLevel " * (MAX_MANIFEST // 24)
    for iteration in range(2500):
        base = crafted if iteration % 250 == 0 else skeleton
        data = _manifest_mutation(rng, base)
        if rng.random() < 0.4:  # the UTF-16 form Windows also accepts
            data = b"\xff\xfe" + data.decode("latin-1").encode("utf-16-le")
        level, access = _guard(iteration, lambda: manifest_execution_level(data))
        assert isinstance(level, str) and level.isalpha() or level == ""
        assert access == access.lower()


def test_fuzz_certificates_and_overlays():
    from pe_triage.core.certificate import parse_certificates
    from pe_triage.core.overlay import classify_overlay

    rng = random.Random(SEED + 13)
    for iteration in range(2000):
        blob = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 96)))
        if rng.random() < 0.5:
            blob = win_certificate(rng.randint(0, 40), extra=blob[:rng.randint(0, 16)]) + blob
        offset = rng.randint(0, 16)
        data = bytes(offset) + blob
        table = _guard(iteration, lambda: parse_certificates(ByteReader(data), offset, rng.randint(0, len(blob) + 32)))
        assert len(table.entries) <= 16
        _guard(iteration, lambda: classify_overlay(data, rng.randint(0, len(data))))
