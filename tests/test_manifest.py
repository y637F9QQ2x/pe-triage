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
    assert manifest["description"] == "Packer and compiler detection with anomaly scoring"
    assert 0 < len(manifest["description"]) <= 50
    assert manifest["longdescription"] == ""


def test_version(manifest):
    from pe_triage import __version__

    version = manifest["version"]
    assert version == "1.1.0" == __version__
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
