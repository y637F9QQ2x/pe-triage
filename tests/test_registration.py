"""Load the plugin exactly as Binary Ninja does: the repository folder imported as a package.

Vector35 chooses the install folder name, so the entry point is imported under a
random package name here; an absolute import of the inner package would either
fail or load a second copy under the plain name, which the tests detect.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = next(
    entry.name
    for entry in os.scandir(ROOT)
    if entry.is_dir() and os.path.isfile(os.path.join(entry.path, "plugin.py"))
)


def _load_entry(name: str):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _unload(name: str) -> None:
    for module_name in [m for m in sys.modules if m == name or m.startswith(name + ".")]:
        del sys.modules[module_name]


def _plain_package_modules():
    return {m for m in sys.modules if m == PACKAGE_DIR or m.startswith(PACKAGE_DIR + ".")}


def test_entry_point_registers_under_a_random_package_name():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    before = _plain_package_modules()
    try:
        _load_entry(name)
        plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
        # every plugin module was imported relative to the random package
        for module in ("bn_adapter", "core.report", "core.pe_parser", "core.signatures", "core.anomalies"):
            assert f"{name}.{PACKAGE_DIR}.{module}" in sys.modules, module
        assert _plain_package_modules() == before

        names = [command.name for command in bn.PluginCommand.registered]
        assert names == [entry[1] for entry in plugin.COMMANDS]
        assert all(command_name.startswith("PE Triage\\") for command_name in names)
        assert len(names) == 7
        assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
        assert bn.Settings.rejected == []
        assert len(bn.BinaryViewType.initial_analysis_callbacks) == 1

        # a second call is a no-op
        assert plugin.register() is False
        assert len(bn.PluginCommand.registered) == len(names)
        assert len(bn.BinaryViewType.initial_analysis_callbacks) == 1
    finally:
        _unload(name)


def test_every_registered_command_has_a_safe_validity_check():
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    try:
        _load_entry(name)
        view = bn.BinaryView(b"MZ" + b"\x00" * 14)
        for command in bn.PluginCommand.registered:
            assert command.kind == "view"
            assert command.is_valid(None) is False
            # the checks are cheap and never raise, also for objects that are not views
            assert command.is_valid(object()) in (True, False)
            expected = not command.name.split("\\")[-1].startswith(("Show", "Export", "Clear"))
            assert command.is_valid(view) is expected, command.name
            assert command.description
    finally:
        _unload(name)


def test_entry_point_swallows_import_error_without_binary_ninja(monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # makes "import binaryninja" raise ModuleNotFoundError
    try:
        module = _load_entry(name)
        assert module.__name__ == name
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)


def test_entry_point_reports_other_import_errors(monkeypatch):
    """A broken API (a name missing from binaryninja) must not make the plugin vanish silently."""
    import types

    name = "bnplugin_" + uuid.uuid4().hex[:12]
    monkeypatch.setitem(sys.modules, "binaryninja", types.ModuleType("binaryninja"))
    try:
        try:
            _load_entry(name)
        except ImportError as exc:
            assert "cannot import name" in str(exc) or "binaryninja" in str(exc)
        else:  # pragma: no cover - only reached on a bug
            raise AssertionError("the import error was swallowed")
        assert bn.PluginCommand.registered == []
    finally:
        _unload(name)


def test_entry_point_imported_as_a_loose_module_does_nothing():
    """Tools that import the folder's __init__.py without a package (pytest, linters) get an empty module."""
    spec = importlib.util.spec_from_file_location("loose_entry", os.path.join(ROOT, "__init__.py"),
                                                  submodule_search_locations=None)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert not hasattr(module, "_r")
    assert bn.PluginCommand.registered == []
