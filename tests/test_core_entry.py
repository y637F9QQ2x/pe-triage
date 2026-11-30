from __future__ import annotations

import struct

from pe_builder import SCN_CODE, SCN_DATA, SCN_RWX, PEBuilder, SectionSpec
from pe_triage.core.entry import MAX_HOPS, follow_entry, skip_nops
from pe_triage.core.pe_parser import parse_pe

UPX_STUB = bytes.fromhex("60be00104000 8dbe00f0ffff".replace(" ", "")) + b"\x57\x83\xcd\xff" + b"\x90" * 16


def _chain(first: bytes, second: bytes = UPX_STUB, **options):
    built = PEBuilder(sections=[SectionSpec(b".text", first + b"\xcc" * 32), SectionSpec(b".stub", second, SCN_RWX)],
                      **options).build()
    data = built.bytes()
    return built, parse_pe(data), follow_entry(parse_pe(data), data)


def _rel32(source: int, target: int, length: int = 5) -> bytes:
    return struct.pack("<i", target - (source + length))


def test_jmp_rel32_into_another_section():
    built, info, chain = _chain(b"\xe9" + _rel32(0x1000, 0x2000))
    assert [(hop.source, hop.target, hop.kind) for hop in chain.hops] == [(0x1000, 0x2000, "jmp rel32")]
    assert chain.final == 0x2000 and chain.code[1].startswith(UPX_STUB[:8])
    assert chain.describe() == "jmp rel32 to RVA 0x2000"
    assert chain.stop == ""  # the stub's first instruction is not a transfer


def test_short_jumps_push_ret_and_call_pop():
    _, _, chain = _chain(b"\xeb\x02\x90\x90\xe9" + _rel32(0x1004, 0x2000))
    assert [hop.kind for hop in chain.hops] == ["jmp rel8", "jmp rel32"]
    _, _, chain = _chain(b"\x68" + struct.pack("<I", 0x402000) + b"\xc3")
    assert [(hop.kind, hop.target) for hop in chain.hops] == [("push imm32; ret", 0x2000)]
    _, _, chain = _chain(b"\xe8" + _rel32(0x1000, 0x2000), b"\x58" + UPX_STUB)
    assert [hop.kind for hop in chain.hops] == ["call rel32 into a pop"]
    _, _, chain = _chain(b"\xe8" + _rel32(0x1000, 0x2000))  # the target does not pop: an ordinary call
    assert chain.hops == ()
    _, _, chain = _chain(b"\xe8\x00\x00\x00\x00\x58")  # call $+5; pop (get the program counter)
    assert chain.hops == ()


def test_indirect_jumps_through_a_pointer():
    pointer = struct.pack("<I", 0x402000)
    _, _, chain = _chain(b"\xff\x25" + struct.pack("<I", 0x401010) + b"\x90" * 10 + pointer)
    assert [(hop.kind, hop.target) for hop in chain.hops] == [("jmp [pointer]", 0x2000)]
    # x64: the slot is RIP-relative and holds a 64-bit pointer
    base = 0x140000000
    code = b"\xff\x25" + struct.pack("<i", 0x10 - 6) + b"\x90" * 10 + struct.pack("<Q", base + 0x2000)
    _, _, chain = _chain(code, pe32_plus=True)
    assert [(hop.kind, hop.target) for hop in chain.hops] == [("jmp [pointer]", 0x2000)]
    # a pointer slot without file data stops the chain
    _, _, chain = _chain(b"\xff\x25" + struct.pack("<I", 0x7FFF0000))
    assert chain.hops == ()


def test_jumps_through_import_slots_stop():
    built = PEBuilder(imports=[("mscoree.dll", ["_CorExeMain"])]).build()
    iat = struct.unpack_from("<I", built.data, built.directory(12))[0]
    code = b"\xff\x25" + struct.pack("<I", built.image_base + iat)
    data = PEBuilder(imports=[("mscoree.dll", ["_CorExeMain"])], sections=[SectionSpec(b".text", code + b"\xcc" * 8)]).build()
    info = parse_pe(data.bytes())
    chain = follow_entry(info, data.bytes())
    assert chain.hops == () and chain.stop == "jmp through an import slot"


def test_loops_missing_data_and_the_hop_limit():
    _, _, chain = _chain(b"\xeb\xfe")  # jmp $
    assert [hop.target for hop in chain.hops] == [0x1000] and chain.stop == "the transfer loops"
    _, _, chain = _chain(b"\xe9" + _rel32(0x1000, 0x7000))
    assert chain.stop == "no file data at the target"
    _, _, chain = _chain(b"\x68" + struct.pack("<I", 0x100) + b"\xc3")  # below the image base
    assert chain.hops == () and chain.stop == "push imm32; ret leaves the image"
    hops = b"".join(b"\xeb\x00" for _ in range(MAX_HOPS + 2))
    _, _, chain = _chain(hops)
    assert len(chain.hops) == MAX_HOPS


def test_entry_points_without_file_data():
    data = PEBuilder(entry_rva=0x7FFF0000).build().bytes()
    chain = follow_entry(parse_pe(data), data)
    assert chain.hops == () and chain.code == () and chain.stop == "no file data at the entry point"
    data = PEBuilder(entry_rva=0, dll=True).build().bytes()
    assert follow_entry(parse_pe(data), data).final == 0


def test_skip_nops():
    assert skip_nops(b"\x90\x90\x60") == 2
    assert skip_nops(b"\x90" * 40) == 16
    assert skip_nops(b"") == 0


def test_data_sections_are_followed_too():
    _, _, chain = _chain(b"\xe9" + _rel32(0x1000, 0x2000), b"\x00" * 16)
    assert chain.final == 0x2000
    built = PEBuilder(sections=[SectionSpec(b".text", b"\xe9" + _rel32(0x1000, 0x2000)), SectionSpec(b".d", b"", SCN_DATA,
                                                                                                   raw_size=0,
                                                                                                   virtual_size=0x100)])
    data = built.build().bytes()
    assert follow_entry(parse_pe(data), data).stop == "no file data at the target"
    assert SCN_CODE  # imported for readers of this module: the stub sections above are RWX
