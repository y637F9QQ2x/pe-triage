from __future__ import annotations

import pytest

from pe_builder import PEBuilder
from pe_triage.core.loadconfig import parse_load_config
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.reader import ByteReader


@pytest.mark.parametrize("plus", [False, True])
def test_fields_are_decoded(plus):
    values = dict(security_cookie=0x401234 if not plus else 0x140001234, se_handler_table=0x402000,
                  se_handler_count=3, guard_cf_function_table=0x403000, guard_cf_function_count=7, guard_flags=0x10500)
    config = parse_pe(PEBuilder(pe32_plus=plus, load_config=values).build().bytes()).load_config
    assert config.problem == ""
    assert config.size == (0x94 if plus else 0x5C) == config.directory_size
    for key, value in values.items():
        assert getattr(config, key) == value, key


def test_fields_beyond_the_structure_size_are_absent():
    config = parse_pe(PEBuilder(load_config=dict(size=0x48, security_cookie=0x401000, guard_flags=0x100))
                      .build().bytes()).load_config
    assert config.security_cookie == 0x401000
    assert config.se_handler_table == 0  # 0x48 bytes still cover the SafeSEH fields
    assert config.guard_flags is None and config.guard_cf_function_table is None


def test_problems():
    config = parse_pe(PEBuilder(directories={10: (0x7FFF0000, 0x40)}).build().bytes()).load_config
    assert config.problem == "the load configuration is not backed by file data"
    config = parse_pe(PEBuilder(load_config=dict(size=4)).build().bytes()).load_config
    assert config.problem == "the structure's Size field is 4"
    built = PEBuilder(load_config=dict(size=0x5C)).build()
    data = built.bytes()[:built.raw_of["cfg"] + 0x20]
    assert "cut off by the end of the file" in parse_pe(data).load_config.problem
    assert parse_load_config(ByteReader(b"\x00\x00"), lambda rva: 0, 0x1000, 0x40, False).problem


def test_no_load_configuration():
    assert parse_pe(PEBuilder().build().bytes()).load_config is None
