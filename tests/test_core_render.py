from __future__ import annotations

from dataclasses import replace

from pe_builder import PEBuilder
from pe_triage.core.anomalies import Anomaly
from pe_triage.core.render import md_escape, plain_escape, render_markdown, render_text, summary_line
from pe_triage.core.report import ResourceSummary, TriageReport, triage
from pe_triage.core.serialize import TriageState, state_from_json, state_to_json
from pe_triage.core.signatures import Detection

NOW = 1_800_000_000


def test_escaping():
    assert plain_escape("a\x00b\x1b[31m\x7f\x9fcé") == "a\\x00b\\x1b[31m\\x7f\\x9fcé"
    assert md_escape("[a](http://e.co) | <b>&") == "\\[a\\]\\(http\\:\\/\\/e\\.co\\) \\| &lt;b&gt;&amp;"
    assert md_escape("tab\there") == "tab\\\\x09here"


def test_summary_lines():
    report = TriageReport("a.exe", 1, "", "", "", score=30, tls_callbacks=(0x401000,), detections=(
        Detection("UPX", 0.95, ("stub",), "packer"), Detection("Example protector", 0.4, ("names",), "protector"),
        Detection("Microsoft Visual C++", 0.7, ("rich",), "compiler"),
    ))
    assert summary_line(report) == ("anomaly score 30/100; packer: UPX (0.95); protector: Example protector "
                                    "(possible, 0.40); compiler: Microsoft Visual C++; 1 TLS callback(s)")
    broken = TriageReport("x.bin", 1, "", "", "", error="bad\x1b")
    assert summary_line(broken) == "not a PE image: bad\\x1b"


def test_reports_of_a_fixed_image():
    report = triage(PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])]).build().bytes(), "fixed.exe", now=NOW)
    markdown = render_markdown(report)
    assert markdown.startswith("# PE Triage: fixed\\.exe\n")
    assert "| Linker version | 14\\.29 |" in markdown and "## Sections" in markdown
    text = render_text(report)
    assert text.startswith("PE Triage: fixed.exe\n") and "  Linker version: 14.29" in text
    error = triage(b"junk", "junk.bin", now=NOW)
    assert "| Error |" in render_markdown(error) and render_text(error).count("\n") < 12


def _crafted_state() -> TriageState:
    """A stored report with strings a crafted database could hold (they are not checked against the file)."""
    report = triage(PEBuilder(imports=[("KERNEL32.dll", ["ExitProcess"])]).build().bytes(), "a.exe", now=NOW)
    report = replace(
        report,
        linker_version="[a](http://e.co)",
        anomalies=(Anomaly("x\x1b[31m", "low", "detail"),),
        resources=(ResourceSummary("RCDATA", "1", 0, 0x1000, 16, 1.0, "k\x07"),),
    )
    return state_from_json(state_to_json(TriageState(report)))  # read back as from the database


def test_stored_strings_are_escaped_in_every_rendering():
    report = _crafted_state().report
    assert report.linker_version == "[a](http://e.co)"  # the stored document accepts it
    markdown = render_markdown(report)
    row = next(line for line in markdown.splitlines() if line.startswith("| Linker version |"))
    assert "](" not in row and row == "| Linker version | \\[a\\]\\(http\\:\\/\\/e\\.co\\) |"
    assert row.replace("\\|", "").count("|") == 3  # no extra table cell
    text = render_text(report)
    assert "\x1b" not in text and "\x07" not in text
    assert "[low] x\\x1b[31m: detail" in text and ", k\\x07" in text
