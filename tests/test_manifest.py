from __future__ import annotations

import json
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
SERVER_VERSION_RE = re.compile(r"^v?(\d+)([.-](\d+))?([.-](\d+))?$")
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}


@pytest.fixture(scope="module")
def manifest():
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, expected in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], expected), key
        assert not isinstance(manifest[key], bool), key
    assert manifest["pluginmetadataversion"] == 2


def test_name(manifest):
    name = manifest["name"]
    assert name == "PE Anomaly Triage"
    assert 0 < len(name) <= 64
    assert not any(word in name.lower() for word in FORBIDDEN_NAME_WORDS)


def test_type_api_and_platforms(manifest):
    assert manifest["type"] and set(manifest["type"]) <= ALLOWED_TYPES
    assert manifest["type"] == ["helper"]
    assert manifest["api"] == ["python3"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == {"Darwin", "Linux", "Windows"}
    assert all(isinstance(text, str) and text for text in manifest["installinstructions"].values())


def test_descriptions(manifest):
    assert manifest["description"] == "PE anomaly scoring and toolchain detection"
    assert 0 < len(manifest["description"]) <= 50


def test_long_description_is_shown_instead_of_the_readme(manifest):
    """100+ characters of Markdown, so the Extension Manager shows it (the README's relative links would break)."""
    from pe_triage import plugin

    text = manifest["longdescription"]
    assert len(text) >= 100
    assert "## Features" in text and "## Usage" in text and text.index("## Features") < text.index("## Usage")
    assert "](" not in text  # no links, relative or not
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.split("\\")[-1] in text, name
    assert "Plugins > PE Triage > Triage file" in text and "Settings > PE Triage" in text
    assert "No packer or protector byte signatures are built in." in text
    assert "Kazuma Matsumoto" not in text and "\r" not in text


def test_readme_ends_with_the_license_line():
    readme = _read("README.md")
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")
    assert "Kazuma Matsumoto" not in readme  # the name stays in the formal metadata (LICENSE, plugin.json)


def test_version(manifest):
    from pe_triage import __version__

    version = manifest["version"]
    assert version == "1.1.5" == __version__
    assert VERSION_RE.match(version) and SERVER_VERSION_RE.match(version)
    assert len(version) <= 16


def test_author_dependencies_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert len(manifest["author"]) <= 128
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["dependencies"] == {}


def test_license_matches_the_file(manifest):
    text = _read("LICENSE")
    assert manifest["license"] == {"name": "MIT", "text": text}
    assert text.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert 'THE SOFTWARE IS PROVIDED "AS IS"' in text
    assert text.endswith("SOFTWARE.\n")
    assert "\r" not in text


def test_root_files_exist():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", "pyproject.toml", ".gitignore"):
        assert os.path.isfile(os.path.join(ROOT, name)), name


def test_gitignore_entries():
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= entries


def test_pytest_configuration():
    text = _read("pyproject.toml")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text


def test_install_instructions(manifest):
    expected = "Install via the Extension Manager (Plugins > Manage Extensions)."
    assert manifest["installinstructions"] == {"Darwin": expected, "Linux": expected, "Windows": expected}


def test_line_endings_and_coverage_configuration():
    assert _read(".gitattributes") == "* text=auto eol=lf\n"
    text = _read("pyproject.toml")
    assert 'include = ["pe_triage/core/*"]' in text and "fail_under = 90" in text and "branch = true" in text


def test_ci_and_release_workflows():
    ci = _read(os.path.join(".github", "workflows", "ci.yml"))
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci.lower()  # scarce macOS runners get CANCELLED under load and fail the run
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci
    assert "fail-fast: false" in ci
    assert "python -m coverage run -m pytest tests/ -v" in ci and "python -m coverage report" in ci
    assert "uses: Vector35/plugin_actions@v1" in _read(os.path.join(".github", "workflows", "release.yml"))


def test_readme_credits_prior_art():
    readme = _read("README.md")
    assert "## Prior art" in readme
    section = " ".join(readme[readme.index("## Prior art"):readme.index("## Development")].split())  # unwrapped
    for name in (
        "Triage Summary",
        "capa explorer",
        "Hyara",
        "Obfuscation Detection",
        "Detect It Easy",
        "PEiD",
        "pefile",
        "pestudio",
        "Manalyze",
        "Exeinfo PE",
    ):
        assert name in section, name
    assert "not affiliated with or endorsed by" in section and "No code from these projects is used" in section
    # no claim to be the first, only or best tool of its kind
    assert not re.search(r"\b(first|only|best)\s+(binary ninja\s+)?(plugin|extension|tool)\b", readme, re.IGNORECASE)


def test_bundled_data_has_a_provenance_record():
    from pe_triage.core import ordinals

    text = _read(os.path.join("pe_triage", "core", "PROVENANCE.md"))
    for word in ("pefile", "2024.8.26", "MIT", "tools/gen_ordinals.py", "sigdata.py", "Detect It Easy"):
        assert word in text, word
    assert f"pefile](https://github.com/erocarrera/pefile) {ordinals.PEFILE_VERSION}" in text
    assert "pe_triage/core/PROVENANCE.md" in _read("README.md")  # the license section points to it
