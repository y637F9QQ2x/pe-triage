"""Static checks of the repository layout and of the engineering rules (AST based)."""

from __future__ import annotations

import ast
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = next(
    entry.name
    for entry in os.scandir(ROOT)
    if entry.is_dir() and os.path.isfile(os.path.join(entry.path, "plugin.py"))
)
PACKAGE = os.path.join(ROOT, PACKAGE_DIR)
CORE = os.path.join(PACKAGE, "core")
BN_MODULES = {"bn_adapter.py", "plugin.py"}
FORBIDDEN_MODULES = {
    "subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc", "asyncio",
    "requests", "ctypes", "pickle", "marshal", "shelve", "multiprocessing", "webbrowser", "importlib",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_OS_CALLS = {
    "system", "popen", "startfile", "fork", "forkpty", "remove", "unlink", "removedirs", "rmdir",
    "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
    "posix_spawn", "posix_spawnp",
}
CORE_MODULES = ("pe_parser", "signatures", "rich_header", "imphash", "tls", "anomalies", "entropy", "clr", "exports",
                "resources", "loadconfig", "certificate", "overlay", "entry", "toolsets", "userdb", "patterns",
                "annotate", "render", "timefmt")


def _python_files(base):
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = [name for name in subdirectories if name != "__pycache__"]
        for name in sorted(files):
            if name.endswith(".py"):
                yield os.path.join(directory, name)


def _parse(path):
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, alias.name, 0
        elif isinstance(node, ast.ImportFrom):
            yield node, node.module or "", node.level


PACKAGE_FILES = list(_python_files(PACKAGE))
CORE_FILES = list(_python_files(CORE))
TEST_FILES = list(_python_files(os.path.join(ROOT, "tests")))


def test_layout():
    for relative in (
        "__init__.py", "plugin.json", "LICENSE", "README.md", "pyproject.toml", ".gitignore",
        f"{PACKAGE_DIR}/__init__.py", f"{PACKAGE_DIR}/core/__init__.py", f"{PACKAGE_DIR}/bn_adapter.py",
        f"{PACKAGE_DIR}/plugin.py", "tests/conftest.py", "tests/fake_binaryninja/binaryninja/__init__.py",
        "tests/test_adapter.py", "tests/test_manifest.py", "tests/test_registration.py",
    ):
        assert os.path.isfile(os.path.join(ROOT, relative)), relative
    for module in CORE_MODULES:
        assert os.path.isfile(os.path.join(CORE, f"{module}.py")), module
        assert os.path.isfile(os.path.join(ROOT, "tests", f"test_core_{module}.py")), module


def test_entry_point_contract():
    with open(os.path.join(ROOT, "__init__.py"), encoding="utf-8") as handle:
        text = handle.read()
    assert text == (
        "if __package__:  # imported by Binary Ninja as a plugin package (other tools may import this file on its own)\n"
        "    try:\n"
        f"        from .{PACKAGE_DIR}.plugin import register as _r\n"
        "    except ModuleNotFoundError as _missing:\n"
        "        # Only a missing Binary Ninja API (the folder imported outside Binary Ninja) is silent;\n"
        "        # any other import failure is raised so that Binary Ninja logs why the plugin did not load.\n"
        "        if _missing.name != \"binaryninja\":\n"
        "            raise\n"
        "    else:\n"
        "        _r()\n"
    )


def test_package_init_holds_only_the_version():
    from pe_triage import __version__

    tree = _parse(os.path.join(PACKAGE, "__init__.py"))
    assert all(isinstance(node, (ast.Expr, ast.Assign)) for node in tree.body)
    assert __version__ == "1.1.2"


@pytest.mark.parametrize("path", CORE_FILES, ids=os.path.basename)
def test_core_imports_only_the_standard_library(path):
    for _, module, level in _imports(_parse(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", path
        assert top == "__future__" or top in sys.stdlib_module_names, (path, module)


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_only_glue_modules_import_binaryninja(path):
    uses_bn = any(module.split(".")[0] == "binaryninja" and not level for _, module, level in _imports(_parse(path)))
    if uses_bn:
        assert os.path.basename(path) in BN_MODULES and os.path.dirname(path) == PACKAGE


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_package_imports_are_relative(path):
    for node, module, level in _imports(_parse(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != PACKAGE_DIR, f"{path}:{node.lineno} imports the package by name"
        assert top in sys.stdlib_module_names or top in ("__future__", "binaryninja"), (path, module)


@pytest.mark.parametrize("path", PACKAGE_FILES + [os.path.join(ROOT, "__init__.py")], ids=os.path.basename)
def test_no_dynamic_code_execution_network_or_processes(path):
    tree = _parse(path)
    for _, module, level in _imports(tree):
        if not level:
            assert module.split(".")[0] not in FORBIDDEN_MODULES, (path, module)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "os" and not node.level:
            assert not {alias.name for alias in node.names} & (FORBIDDEN_OS_CALLS | {"*"}), (path, node.lineno)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_CALLS, (path, node.lineno)
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "os":
                    assert node.func.attr not in FORBIDDEN_OS_CALLS, (path, node.lineno)


@pytest.mark.parametrize("path", CORE_FILES, ids=os.path.basename)
def test_core_has_no_mutable_module_state(path):
    """Module-level names in core are constants: no lists, dicts or sets, and no ``global`` statements."""
    tree = _parse(path)
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        if any(isinstance(target, ast.Name) and target.id == "__all__" for target in targets):
            continue
        assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
            path, node.lineno,
        )
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            assert value.func.id not in ("list", "dict", "set", "bytearray"), (path, node.lineno)
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Global), (path, node.lineno)


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=os.path.basename)
def test_future_annotations(path):
    tree = _parse(path)
    body = [node for node in tree.body if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant))]
    if os.path.basename(path) == "__init__.py":
        return
    assert body and isinstance(body[0], ast.ImportFrom) and body[0].module == "__future__", path
    assert any(alias.name == "annotations" for alias in body[0].names), path


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=os.path.basename)
def test_python_310_compatible_constructs(path):
    tree = _parse(path)
    for _, module, level in _imports(tree):
        assert module not in ("tomllib",), path
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {alias.name for alias in node.names} & {"Self", "override", "TypeAlias", "LiteralString"}, path
        if isinstance(node, ast.Name):
            assert node.id not in ("ExceptionGroup", "BaseExceptionGroup"), path
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in {("datetime", "UTC"), ("itertools", "batched")}, path
        for newer in ("TryStar", "TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"):
            node_type = getattr(ast, newer, None)
            assert node_type is None or not isinstance(node, node_type), (path, newer)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), path


def test_text_files_are_utf8_without_bom_and_use_lf():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache", ".git")]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".yml")) or name in ("LICENSE", ".gitignore"):
                with open(os.path.join(directory, name), "rb") as handle:
                    raw = handle.read()
                assert not raw.startswith(b"\xef\xbb\xbf"), name
                assert b"\r\n" not in raw, name
                raw.decode("utf-8")


def test_no_large_or_binary_fixtures_are_committed():
    ignored_directories = ("__pycache__", ".pytest_cache", ".git", "htmlcov")
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ignored_directories]
        for name in files:
            if name == ".coverage" or name.startswith(".coverage."):
                continue  # local coverage data (ignored by git)
            path = os.path.join(directory, name)
            assert os.path.getsize(path) < 64 * 1024 or name == "ordinals.py", path
            assert not name.lower().endswith((".exe", ".dll", ".sys", ".bin", ".bndb")), path


def test_readme_documents_every_command_and_setting():
    from pe_triage import plugin

    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.split("\\")[-1] in readme, name
        assert "Plugins > PE Triage > " + name.split("\\")[-1] in readme, name  # the full menu path
    for key, properties in plugin.SETTINGS:
        assert f"`{key}`" in readme, key
        assert f"| `{key}` | {properties['title']} |" in readme, key  # every setting with its title
    for variable in ("PE_TRIAGE_REAL_BINARIES", "BN_INSTALL_DIR"):  # the opt-in test variables
        assert f"`{variable}" in readme, variable
    assert 'python -m pip install pytest "coverage[toml]"' in readme
    assert "python -m coverage run -m pytest tests/ -v" in readme and "python -m coverage report" in readme


def test_readme_documents_the_user_signature_search_limit():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        readme = " ".join(handle.read().split())
    sentence = readme[readme.index("`ep_only = false` searches"):][:400]
    assert "at most at the first 256 places" in sentence and "first 256 offsets" in sentence
    from pe_triage.core import signatures

    with open(signatures.__file__, encoding="utf-8") as handle:
        source = handle.read()
    assert "signature.pattern.search(region, limit=256)" in source  # the documented limit is the one used


def test_readme_lists_every_signature_and_check():
    from pe_triage.core.anomalies import score_anomalies  # noqa: F401  (module must import)
    from pe_triage.core.signatures import CONTENT_MARKERS, SECTION_SIGNATURES

    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    for signature in SECTION_SIGNATURES:
        assert signature.name in readme, signature.name
        for alias in signature.section_names:
            assert f"`{alias}`" in readme, alias
    for marker in CONTENT_MARKERS:
        assert marker.name in readme, marker.name
    from pe_triage.core.sigdata import DOTNET_MARKERS, VERSION_INFO_MARKERS

    for marker in DOTNET_MARKERS:
        assert marker.name in readme and marker.needle.decode("latin-1") in readme, marker.name
    for needle, name, _, _ in VERSION_INFO_MARKERS:
        assert f"`{needle}`" in readme and name in readme, name
    with open(os.path.join(CORE, "anomalies.py"), encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    names = {
        node.args[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add"
        and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
    }
    assert len(names) > 30
    for name in names:
        assert f"`{name}`" in readme, name


def test_provenance_names_a_public_source_for_every_built_in_identifier():
    """Every built-in identifier is listed in core/PROVENANCE.md next to the public source it comes from."""
    from pe_triage.core.overlay import MAGICS, PYINSTALLER_MAGIC, _COOKIES
    from pe_triage.core.sigdata import CONTENT_MARKERS, DOTNET_MARKERS, SECTION_SIGNATURES, VERSION_INFO_MARKERS

    with open(os.path.join(CORE, "PROVENANCE.md"), encoding="utf-8") as handle:
        provenance = handle.read()
    names = {signature.name for signature in SECTION_SIGNATURES}
    names |= {marker.name for marker in CONTENT_MARKERS + DOTNET_MARKERS}
    names |= {name for _, name, _, _ in VERSION_INFO_MARKERS}
    for name in names:
        assert name in provenance, name
    for signature in SECTION_SIGNATURES:
        for alias in signature.section_names:
            assert f"`{alias}`" in provenance, alias
    for _, _, description in MAGICS + _COOKIES:
        assert description.split()[0] in provenance, description
    for source in ("PKWARE", "7zFormat.txt", "RARLAB", "MS-CAB", "RFC 1952", "bzip2", "xz file format", "ISO 32000",
                   "PNG", "MS-CFB", "CodeView", "X.690", "PEP 441"):
        assert source in provenance, source
    assert PYINSTALLER_MAGIC and "PyInstaller" in provenance
    for text in ("pefile", "2024.8.26", "MIT", "tools/gen_ordinals.py", "No byte patterns of third-party code"):
        assert text in provenance, text


def test_no_third_party_signature_tables_are_bundled():
    """Packer and protector stub signatures and the Rich product-id table are not shipped (licence hygiene)."""
    from pe_triage.core import sigdata, signatures

    for removed in ("ENTRY_SIGNATURES", "EntrySignature"):
        assert not hasattr(sigdata, removed) and not hasattr(signatures, removed)
    assert not os.path.exists(os.path.join(CORE, "richdb.py"))
    for path in PACKAGE_FILES:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        assert "userdb.txt and Detect It Easy databases" not in text, path


def test_readme_tables_match_the_built_in_identifiers():
    """Every built-in identifier appears in the README with its category, confidence and scope."""
    from pe_triage.core.sigdata import CONTENT_MARKERS, DOTNET_MARKERS, SECTION_SIGNATURES

    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    for marker in CONTENT_MARKERS:
        where = {"file": "the file", "headers": "the headers"}[marker.scope]
        assert f"| {marker.name} | {marker.category} | {marker.confidence:g} | {where} |" in readme, marker
    for signature in SECTION_SIGNATURES:
        names = ", ".join(f"`{alias}`" for alias in signature.section_names)
        assert f"| {signature.name} | {signature.category} | {signature.confidence:g} | {names} |" in readme, signature
    for marker in DOTNET_MARKERS:
        needle = marker.needle.decode("latin-1")
        assert f"| {marker.name} | {marker.category} | {marker.confidence:g} | `{needle}` |" in readme, marker
