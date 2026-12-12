from __future__ import annotations

import hashlib

import pytest

from pe_builder import SCN_DATA, SCN_RWX, PEBuilder, SectionSpec
from pe_triage.core.annotate import (
    COMMENT_PREFIX,
    MAX_COMMENT_LINE,
    entry_point_comment,
    merge_comment,
    strip_comment,
    tls_callback_comment,
    tls_callback_name,
)
from pe_triage.core.render import md_escape, plain_escape, render_markdown, render_text, summary_line
from pe_triage.core.report import REPORT_SCHEMA, TriageReport, triage
from pe_triage.core.signatures import Detection
from pe_triage.core.timefmt import format_timestamp

NOW = 1_800_000_000


def _sample(**options) -> bytes:
    defaults = dict(
        imports=[("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress"])],
        tls_callbacks=[0x1000],
        rich=[(0x104, 30148, 12)],
        pdb_path=r"C:\work\sample.pdb",
        sections=[SectionSpec(b"UPX0", b"", SCN_RWX, virtual_size=0x4000, raw_size=0),
                  SectionSpec(b"UPX1", bytes.fromhex("b84d59504b50c3") + b"\x90" * 64, SCN_RWX)],
        entry=(1, 0),
        overlay=b"overlay-data",
        checksum="auto",
    )
    defaults.update(options)
    return PEBuilder(**defaults).build().bytes()


def test_triage_collects_everything():
    data = _sample()
    phases = []
    report = triage(data, "sample.exe", now=NOW, progress=phases.append)
    assert report.ok and report.error == ""
    assert report.schema == REPORT_SCHEMA
    assert report.file_name == "sample.exe"
    assert report.file_size == len(data)
    assert report.md5 == hashlib.md5(data).hexdigest()
    assert report.sha1 == hashlib.sha1(data).hexdigest()
    assert report.sha256 == hashlib.sha256(data).hexdigest()
    assert not report.pe32_plus and report.machine == 0x14C and report.machine_name == "x86"
    assert report.subsystem_name == "Windows console"
    assert not report.is_dll
    assert report.image_base == 0x400000
    assert report.entry_section == "UPX1"
    assert report.entry_va == 0x400000 + report.entry_point
    assert report.linker_version == "14.29"
    assert report.checksum_computed == report.checksum_stored != 0
    assert report.imphash == hashlib.md5(b"kernel32.loadlibrarya,kernel32.getprocaddress").hexdigest()
    assert report.import_dlls == 1 and report.import_functions == 2
    assert report.pdb_path == r"C:\work\sample.pdb"
    assert report.overlay_size == len(b"overlay-data")
    assert report.tls_callbacks == (0x401000,)
    assert report.rich is not None and report.rich.checksum_valid and report.rich.entries[0].tool_id == 0x104
    assert [section.name for section in report.sections] == ["UPX0", "UPX1", ".idata", ".tls", ".debug"]
    assert report.sections[1].flags == "RWX"
    assert report.packers and report.packers[0].name == "UPX"
    names = {item.name for item in report.anomalies}
    assert {"wx_section", "executable_without_file_data", "tls_callbacks", "overlay"} <= names
    assert 0 < report.score <= 100
    assert phases == ["hashing the file", "parsing the PE headers", "computing section entropy",
                      "decoding the Rich header, TLS directory and resources",
                      "matching packer and compiler signatures", "scoring anomalies"]
    assert report.triaged_at == NOW and report.entropy_threshold == 7.2 and report.tool_version == ""
    assert 0.0 < report.file_entropy < 8.0
    assert triage(bytearray(data), "sample.exe", now=NOW) == report
    assert triage(memoryview(data), "sample.exe", now=NOW) == report


def test_triage_of_files_that_are_not_pe_images():
    report = triage(b"not a PE file at all", "x.bin")
    assert not report.ok
    assert "smaller than a DOS header" in report.error
    assert report.md5 == hashlib.md5(b"not a PE file at all").hexdigest()
    assert report.sections == () and report.detections == () and report.score == 0
    assert triage(b"", "empty").error


def test_progress_exceptions_propagate():
    class Stop(Exception):
        pass

    def stop(message: str) -> None:
        if message.startswith("computing"):
            raise Stop()

    with pytest.raises(Stop):
        triage(_sample(), progress=stop)


def test_progress_is_polled_inside_the_long_phases():
    import traceback

    class Stop(Exception):
        pass

    data = _sample(overlay=b"\x00" * (4 * 1024 * 1024))  # a multi-MiB file
    seen = []

    def stop_on_the_third_entropy_call(message: str) -> None:
        seen.append(message)
        if seen.count("computing section entropy") == 3:
            raise Stop()

    with pytest.raises(Stop) as caught:
        triage(data, progress=stop_on_the_third_entropy_call)
    frames = [frame.name for frame in traceback.extract_tb(caught.value.__traceback__)]
    assert "range_entropies" in frames  # raised from inside the counting, not between phases
    phases = []
    triage(data, now=NOW, progress=phases.append)
    assert phases.count("computing section entropy") == 1 + 4  # the phase, then once per MiB counted
    assert phases.count("matching packer and compiler signatures") > 1  # the windowed content searches poll too
    assert [phase for index, phase in enumerate(phases) if phase not in phases[:index]] == [
        "hashing the file", "parsing the PE headers", "computing section entropy",
        "decoding the Rich header, TLS directory and resources", "matching packer and compiler signatures",
        "scoring anomalies"]


def test_triage_without_checksum_field_and_with_unreadable_tls():
    built = PEBuilder(directories={9: (0x7FFF0000, 24)}).build()
    report = triage(built.bytes(), now=NOW)
    assert report.tls_callbacks == ()
    assert any(item.name == "tls_unreadable" for item in report.anomalies)
    built = PEBuilder().build()
    truncated = built.bytes()[:built.checksum_offset + 2]
    report = triage(truncated, now=NOW)
    assert report.ok and report.checksum_computed is None


def test_markdown_rendering_and_escaping():
    data = _sample(sections=[SectionSpec(b"|<b>`x", b"\xc3"), SectionSpec(b"\n\x01*_#", b"d", SCN_DATA)], entry=(0, 0))
    report = triage(data, "evil<script>|name.exe", now=NOW)
    markdown = render_markdown(report)
    assert markdown.startswith("# PE Triage: evil&lt;script&gt;\\|name\\.exe\n")
    assert "<script>" not in markdown and "<b>" not in markdown
    assert "\\|&lt;b&gt;\\`x" in markdown
    assert "\\\\x0a\\\\x01\\*\\_\\#" in markdown
    for heading in ("## Detections", "## Anomalies", "## Sections", "## Rich header", "## TLS callbacks"):
        assert heading in markdown
    assert "| SHA-256 | " + report.sha256 + " |" in markdown
    text = render_text(report)
    assert text.startswith("PE Triage: evil<script>|name.exe\n")
    assert "\\x0a\\x01*_#" in text
    assert "Rich header: key" in text and "TLS callbacks: 0: VA 0x401000" in text
    assert "product id 0x104 build 30148 x12" in text


def test_rendering_of_minimal_and_error_reports():
    plain = triage(PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"] * 1)], checksum="auto").build().bytes(), now=NOW)
    markdown = render_markdown(plain)
    assert "No Rich header." in markdown and "None." in markdown
    assert "## Parser warnings" not in markdown
    empty = TriageReport(file_name="", file_size=0, md5="", sha1="", sha256="")
    assert "No packer, protector, compiler, installer, bundler or user signature matched." in render_markdown(empty)
    assert "No anomalies found." in render_markdown(empty)
    assert "Detections:\n  none" in render_text(empty) and "Anomalies:\n  none" in render_text(empty)
    error = triage(b"MZ" + b"\x00" * 100, "bad.exe")
    assert "| Error | " in render_markdown(error)
    assert "## Detections" not in render_markdown(error)
    assert "Error: " in render_text(error) and "Detections" not in render_text(error)
    built = PEBuilder().build()
    built.u32(built.optional + 92, 40)
    warned = triage(built.bytes(), now=NOW)
    assert "## Parser warnings" in render_markdown(warned)
    assert "Warning: NumberOfRvaAndSizes" in render_text(warned)


def test_summary_line():
    report = triage(_sample(), "s.exe", now=NOW)
    line = summary_line(report)
    assert line.startswith(f"anomaly score {report.score}/100; packer: UPX (0.96)")  # the two section names
    assert "compiler: Microsoft Visual C++" in line
    assert line.endswith("1 TLS callback(s)")
    assert summary_line(triage(b"junk")) .startswith("not a PE image: ")
    quiet = TriageReport(file_name="", file_size=0, md5="", sha1="", sha256="",
                         detections=(Detection("Go", 0.9, ("x",), "compiler"),))
    assert summary_line(quiet) == "anomaly score 0/100; compiler: Go"
    # low-confidence detections are labelled as hints, every category gets its own label
    mixed = TriageReport(file_name="", file_size=0, md5="", sha1="", sha256="", detections=(
        Detection("Example protector", 0.4, ("x",), "protector"), Detection("Delphi", 0.3, ("x",), "compiler"),
        Detection("Inno Setup", 0.9, ("x",), "installer"), Detection("Electron", 0.9, ("x",), "bundler"),
        Detection("Example tool", 0.6, ("x",), "tool"), Detection("Mine", 0.7, ("x",), "user")))
    assert summary_line(mixed) == (
        "anomaly score 0/100; protector: Example protector (possible, 0.40); compiler: Delphi (possible); "
        "installer: Inno Setup; bundler: Electron; tool: Example tool; user signature: Mine (0.70)")


def test_escaping_helpers():
    assert plain_escape("a\x00b\x7f\x9fc\u00e9") == "a\\x00b\\x7f\\x9fc\u00e9"
    assert md_escape("a&b<c>d") == "a&amp;b&lt;c&gt;d"
    assert md_escape("[x](y)") == "\\[x\\]\\(y\\)"
    assert md_escape("\r") == "\\\\x0d"
    assert md_escape("plain words 123") == "plain words 123"


def test_comment_merging():
    assert merge_comment("", "[PE Triage] one") == "[PE Triage] one"
    assert merge_comment("user note", "[PE Triage] one") == "user note\n[PE Triage] one"
    assert merge_comment("user note\n[PE Triage] old\nmore", "[PE Triage] new") == "user note\nmore\n[PE Triage] new"
    assert merge_comment(None, "text") == f"{COMMENT_PREFIX} text"  # type: ignore[arg-type]
    assert merge_comment("", "[PE Triage] a\nb\rc") == "[PE Triage] a b c"
    long_line = merge_comment("", COMMENT_PREFIX + " " + "x" * 2000)
    assert len(long_line) == MAX_COMMENT_LINE and long_line.endswith("...")
    assert merge_comment("note\n[PE Triage] old", ["[PE Triage] a", "b"]) == "note\n[PE Triage] a\n[PE Triage] b"
    assert merge_comment("note", []) == "note"
    assert strip_comment("keep\n  [PE Triage] drop\nalso") == "keep\nalso"
    assert strip_comment("[PE Triage] only") == ""
    assert strip_comment(None) == ""  # type: ignore[arg-type]


def test_comment_texts():
    report = triage(_sample(), "s.exe", now=NOW)
    assert entry_point_comment(report) == f"{COMMENT_PREFIX} entry point; {summary_line(report)}"
    assert tls_callback_comment(0, 2) == f"{COMMENT_PREFIX} TLS callback 0 (1 of 2), runs before the entry point"
    assert tls_callback_name(3) == "tls_callback_3"


@pytest.mark.parametrize(
    "stamp, expected",
    [
        (0, "0x0 (1970-01-01 00:00:00 UTC)"),
        (0x2A425E19, "0x2a425e19 (1992-06-19 22:22:17 UTC)"),
        (0x5F3E9A1C, "0x5f3e9a1c (2020-08-20 15:43:24 UTC)"),
        (0xFFFFFFFF, "0xffffffff (2106-02-07 06:28:15 UTC)"),
        (10 ** 18, "0xde0b6b3a7640000"),
    ],
)
def test_timestamp_formatting(stamp, expected):
    assert format_timestamp(stamp) == expected
