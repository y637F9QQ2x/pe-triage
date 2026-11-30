"""Import hash ("imphash", Mandiant 2014) computed exactly as pefile's ``get_imphash()``.

For every imported function, in import-table order, the string
``<dll>.<function>`` is formed, where ``<dll>`` is the lower-cased DLL name
without a ``.dll``, ``.ocx`` or ``.sys`` extension and ``<function>`` the
lower-cased function name.  An import by ordinal is named through the tables
in :mod:`.ordinals` for oleaut32.dll, ws2_32.dll and wsock32.dll and as
``ord<N>`` otherwise.  The imphash is the MD5 of these strings joined by
commas.

pefile skips names it considers invalid (empty names, characters outside its
allowed sets) and imports by ordinal 0, and replaces invalid DLL names with
``*invalid*``; the same rules apply here so that the hashes agree.
"""

from __future__ import annotations

import hashlib
from typing import Iterable, List, Optional, Tuple, Union

from .ordinals import ORDINAL_TABLES

__all__ = ["compute_imphash", "imphash_string", "normalize_import"]

_STRIPPED_EXTENSIONS = frozenset({"ocx", "sys", "dll"})
_ALPHANUMERIC = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
# pefile.allowed_filename plus path separators (is_valid_dos_filename)
_DLL_CHARACTERS = frozenset(_ALPHANUMERIC + "!#$%&'()-@^_`{}~+,.;=[]:\\/")
# pefile.allowed_function_name plus the extra characters of is_valid_function_name
_FUNCTION_CHARACTERS = frozenset(_ALPHANUMERIC + "._?@$()<>")
_INVALID = "*invalid*"

ImportName = Union[str, int]


def _ordinal(function: ImportName) -> Optional[int]:
    """The ordinal of an import given as an int or as ``"#<decimal>"``; None for a name."""
    if isinstance(function, bool):
        raise TypeError("an import must be a function name (str) or an ordinal (int)")
    if isinstance(function, int):
        if not 0 <= function <= 0xFFFF:
            raise ValueError(f"ordinal {function} is outside 0..65535")
        return function
    if not isinstance(function, str):
        raise TypeError("an import must be a function name (str) or an ordinal (int)")
    digits = function[1:]
    if function.startswith("#") and digits.isascii() and digits.isdigit() and len(digits) <= 5:
        value = int(digits)
        if value <= 0xFFFF:
            return value
    return None


def normalize_import(dll: str, function: ImportName) -> Optional[str]:
    """The ``dll.function`` string pefile contributes for one import (None when pefile skips it).

    ``function`` is a name, or an ordinal given as an int or as ``"#<decimal>"``.
    """
    if not isinstance(dll, str):
        raise TypeError("the DLL name must be a str")
    ordinal = _ordinal(function)
    if not dll:
        return None  # pefile drops descriptors with an empty DLL name
    if not set(dll) <= _DLL_CHARACTERS:
        dll = _INVALID
    library = dll.lower()
    base, dot, extension = library.rpartition(".")
    if dot and extension in _STRIPPED_EXTENSIONS:
        library = base
    if ordinal is not None:
        if ordinal == 0:
            return None  # pefile ignores ordinal 0
        table = ORDINAL_TABLES.get(dll.lower())
        name = table.get(ordinal) if table is not None else None
        function_name = name if name is not None else f"ord{ordinal}"
    else:
        function_name = str(function)
        if not function_name or not set(function_name) <= _FUNCTION_CHARACTERS:
            return None  # empty or invalid names are skipped by pefile
    return f"{library}.{function_name.lower()}"


def imphash_string(imports: Iterable[Tuple[str, ImportName]]) -> str:
    """The comma-joined string whose MD5 is the imphash."""
    parts: List[str] = []
    for item in imports:
        dll, function = item
        normalized = normalize_import(dll, function)
        if normalized is not None:
            parts.append(normalized)
    return ",".join(parts)


def compute_imphash(imports: Iterable[Tuple[str, ImportName]]) -> str:
    """Imphash of ``(dll, function)`` pairs in import-table order.

    ``function`` is the imported name, or the ordinal as an int (or as the
    string ``"#<decimal>"``).  Returns ``""`` for an empty import list, as
    pefile does for a file without an import directory.
    """
    pairs = list(imports)
    if not pairs:
        return ""
    return hashlib.md5(imphash_string(pairs).encode("utf-8"), usedforsecurity=False).hexdigest()
