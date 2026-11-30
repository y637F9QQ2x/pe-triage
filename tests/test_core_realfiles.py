"""Cross-checks against pefile on binaries already present on the machine.

Nothing is committed: the tests read a few Windows system files and the
running Python interpreter.  Those binaries are not controlled by this
repository (their builds differ between machines and CI runners), so the
module is opt-in: set ``PE_TRIAGE_REAL_BINARIES=1`` to run it.  It is also
skipped when the files or pefile are not available.
"""

from __future__ import annotations

import os
import sys

import pytest

from pe_triage.core.checksum import checksum_field_offset, compute_pe_checksum
from pe_triage.core.entropy import section_entropy
from pe_triage.core.imphash import compute_imphash
from pe_triage.core.pe_parser import parse_pe
from pe_triage.core.report import triage
from pe_triage.core.rich_header import parse_rich_header
from pe_triage.core.tls import parse_tls_directory

if not os.environ.get("PE_TRIAGE_REAL_BINARIES"):
    pytest.skip("opt-in: parses uncontrolled system binaries (set PE_TRIAGE_REAL_BINARIES=1)",
                allow_module_level=True)

pefile = pytest.importorskip("pefile")

SYSTEM = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
CANDIDATES = [os.path.join(SYSTEM, name) for name in ("kernel32.dll", "ntdll.dll", "user32.dll", "ws2_32.dll",
                                                      "oleaut32.dll", "notepad.exe", "cmd.exe")]
CANDIDATES.append(sys.executable)


def _is_pe(path: str) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(2) == b"MZ"
    except OSError:
        return False


FILES = [path for path in CANDIDATES if _is_pe(path)]

if not FILES:
    pytest.skip("no PE files available on this machine", allow_module_level=True)


@pytest.fixture(scope="module", params=FILES, ids=os.path.basename)
def sample(request):
    with open(request.param, "rb") as handle:
        data = handle.read()
    return request.param, data, pefile.PE(data=data)


def test_headers_sections_and_overlay_match_pefile(sample):
    _, data, reference = sample
    info = parse_pe(data)
    assert info.entry_point == reference.OPTIONAL_HEADER.AddressOfEntryPoint
    assert info.image_base == reference.OPTIONAL_HEADER.ImageBase
    assert info.timestamp == reference.FILE_HEADER.TimeDateStamp
    assert [s.raw_name for s in info.sections] == [s.Name for s in reference.sections]
    assert [s.virtual_address for s in info.sections] == [s.VirtualAddress for s in reference.sections]
    assert info.overlay_offset == reference.get_overlay_data_start_offset()
    for (_, value), section in zip(section_entropy(data, info.sections), reference.sections):
        assert value == pytest.approx(section.get_entropy(), abs=1e-9)


def test_imphash_matches_pefile(sample):
    _, data, reference = sample
    assert compute_imphash(parse_pe(data).import_tuples()) == reference.get_imphash()


def test_checksum_matches_pefile_and_the_stored_value(sample):
    _, data, reference = sample
    info = parse_pe(data)
    computed = compute_pe_checksum(data, checksum_field_offset(info.e_lfanew))
    assert computed == reference.generate_checksum()
    if os.path.dirname(sample[0]).lower() == SYSTEM.lower():
        assert computed == info.optional_header.checksum  # Microsoft sets valid checksums on system files


def test_rich_header_matches_pefile(sample):
    _, data, reference = sample
    header = parse_rich_header(data)
    if getattr(reference, "RICH_HEADER", None) is None:
        assert header is None
        return
    assert [value for entry in header.entries for value in (entry.comp_id, entry.count)] == reference.RICH_HEADER.values
    assert header.richhash == reference.get_rich_header_hash()
    assert header.checksum_valid  # written by link.exe


def test_tls_directory_matches_pefile(sample):
    _, data, reference = sample
    directory = parse_tls_directory(data, parse_pe(data))
    if not hasattr(reference, "DIRECTORY_ENTRY_TLS"):
        assert directory is None
        return
    assert directory.address_of_callbacks == reference.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks


def test_system_files_triage_cleanly(sample):
    path, data, _ = sample
    report = triage(data, os.path.basename(path))
    assert report.ok
    assert not report.packers
    assert report.score <= 30
    if os.path.dirname(path).lower() == SYSTEM.lower():
        assert any(item.name == "Microsoft Visual C++" for item in report.detections)
