"""User signature databases: PEiD ``userdb.txt`` files and a JSON format.

PEiD-style text format (``;`` starts a comment line)::

    [My packer 1.0]
    signature = EB 08 4D 59 50 41 43 4B ?? ?? ?0
    ep_only = true

JSON format::

    {"signatures": [
        {"name": "My packer", "category": "packer", "confidence": 0.8,
         "entry": "EB 08 4D 59 50 41 43 4B", "ep_only": true},
        {"name": "My protector", "section": ".myprot"},
        {"name": "My bundler", "category": "bundler", "content": "MYBUNDLE!"}
    ]}

An ``entry`` (or PEiD ``signature``) pattern is compared at the entry point
(and after the jumps the entry point leads to) when ``ep_only`` is true, and
searched in the first :data:`MAX_SECTION_SCAN` bytes of the entry point's
section otherwise.  ``section`` matches a section name (ignoring case) and
``content`` searches a literal string in the file.  Entries that cannot be
used are skipped and counted; only a document that is not a signature
database at all raises :class:`~.errors.ParseError`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, List, Optional, Tuple, Union

from .errors import ParseError
from .patterns import BytePattern

__all__ = [
    "MAX_DATABASE_BYTES",
    "MAX_USER_SIGNATURES",
    "MAX_SECTION_SCAN",
    "USER_CATEGORIES",
    "UserSignature",
    "UserDatabase",
    "parse_user_database",
]

#: Largest signature file read.
MAX_DATABASE_BYTES = 8 * 1024 * 1024
#: Signatures kept at most.
MAX_USER_SIGNATURES = 20000
#: Bytes of the entry point's section searched by signatures that are not ``ep_only``.
MAX_SECTION_SCAN = 1024 * 1024
#: Longest signature name kept.
MAX_NAME = 200
#: Longest first-problem text kept in the status line.
MAX_PROBLEM = 200
#: Longest ``content`` string (UTF-8 bytes) a JSON signature may have.
MAX_CONTENT = 256
#: Categories a JSON signature may name ("user" is the default).
USER_CATEGORIES: Tuple[str, ...] = ("packer", "protector", "compiler", "installer", "bundler", "tool", "user")
DEFAULT_CONFIDENCE = 0.7


@dataclass(frozen=True)
class UserSignature:
    name: str
    category: str = "user"
    confidence: float = DEFAULT_CONFIDENCE
    pattern: Optional[BytePattern] = None
    ep_only: bool = True
    section: str = ""
    content: bytes = b""


@dataclass(frozen=True)
class UserDatabase:
    """Parsed signatures plus a note about the entries that were skipped."""

    source: str
    signatures: Tuple[UserSignature, ...] = ()
    skipped: int = 0
    first_problem: str = ""

    @property
    def summary(self) -> str:
        text = f"{len(self.signatures)} user signature(s) from {self.source or 'the signature file'}"
        if self.skipped:
            text += f" ({self.skipped} skipped, first problem: {self.first_problem})"
        return text


class _Collector:
    def __init__(self) -> None:
        self.signatures: List[UserSignature] = []
        self.skipped = 0
        self.first_problem = ""

    def skip(self, problem: str) -> None:
        self.skipped += 1
        if not self.first_problem:
            text = str(problem)
            self.first_problem = text if len(text) <= MAX_PROBLEM else text[:MAX_PROBLEM - 3] + "..."

    def add(self, signature: UserSignature) -> None:
        if len(self.signatures) >= MAX_USER_SIGNATURES:
            self.skip(f"more than {MAX_USER_SIGNATURES} signatures")
            return
        self.signatures.append(signature)


def _clean_name(name: str) -> str:
    text = "".join(char if char.isprintable() else " " for char in str(name)).strip()
    return text[:MAX_NAME]


def _parse_peid(text: str, found: _Collector) -> None:
    name: Optional[str] = None
    pattern: Optional[str] = None
    ep_only: Optional[bool] = None
    line_number = 0

    def flush() -> None:
        if name is None:
            return
        if pattern is None:
            found.skip(f"signature {name!r} has no 'signature =' line")
            return
        try:
            parsed = BytePattern.parse(pattern)
        except ParseError as exc:
            found.skip(f"signature {name!r}: {exc}")
            return
        found.add(UserSignature(name, pattern=parsed, ep_only=True if ep_only is None else ep_only))

    for raw in text.splitlines():
        line_number += 1
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            flush()
            name, pattern, ep_only = _clean_name(line[1:-1]) or f"signature at line {line_number}", None, None
            continue
        key, separator, value = line.partition("=")
        if not separator or name is None:
            continue
        key = key.strip().lower()
        if key == "signature":
            pattern = value.strip()
        elif key == "ep_only":
            ep_only = value.strip().lower() == "true"
    flush()


def _json_signature(item: Any, index: int, found: _Collector) -> None:
    where = f"signature {index}"
    if not isinstance(item, dict):
        found.skip(f"{where} is not an object")
        return
    name = item.get("name")
    if not isinstance(name, str) or not _clean_name(name):
        found.skip(f"{where} has no name")
        return
    name = _clean_name(name)
    category = item.get("category", "user")
    if category not in USER_CATEGORIES:
        found.skip(f"{name!r}: unknown category {category!r}")
        return
    confidence = item.get("confidence", DEFAULT_CONFIDENCE)
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0.05 <= confidence <= 0.99:
        found.skip(f"{name!r}: confidence must be a number between 0.05 and 0.99")
        return
    entry, section, content = item.get("entry"), item.get("section", ""), item.get("content", "")
    ep_only = item.get("ep_only", True)
    if not isinstance(ep_only, bool) or not isinstance(section, str) or not isinstance(content, str):
        found.skip(f"{name!r}: ep_only must be true or false, section and content must be strings")
        return
    pattern = None
    if entry is not None:
        if not isinstance(entry, str):
            found.skip(f"{name!r}: entry must be a hex pattern string")
            return
        try:
            pattern = BytePattern.parse(entry)
        except ParseError as exc:
            found.skip(f"{name!r}: {exc}")
            return
    if pattern is None and not section.strip() and not content:
        found.skip(f"{name!r} has no entry, section or content")
        return
    try:
        encoded = content.encode("utf-8")
        section.encode("utf-8")
    except UnicodeEncodeError:
        found.skip(f"{name!r}: section and content must be valid Unicode text (no lone surrogates)")
        return
    if len(encoded) > MAX_CONTENT:
        found.skip(f"{name!r}: content is {len(encoded)} bytes of UTF-8, more than {MAX_CONTENT}")
        return
    found.add(UserSignature(name, category, round(float(confidence), 2), pattern, ep_only, section.strip()[:8], encoded))


def parse_user_database(text: Union[str, bytes], source: str = "") -> UserDatabase:
    """Parse a PEiD ``userdb.txt`` or a JSON signature document (format chosen by content)."""
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_DATABASE_BYTES:
            raise ParseError(f"the signature file is larger than {MAX_DATABASE_BYTES // (1024 * 1024)} MiB")
        raw = bytes(text)
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        text = raw.decode("utf-8", "replace")
    if not isinstance(text, str):
        raise ParseError("the signature file must be text")
    if len(text) > MAX_DATABASE_BYTES:
        raise ParseError(f"the signature file is larger than {MAX_DATABASE_BYTES // (1024 * 1024)} MiB")
    found = _Collector()
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            document = json.loads(stripped, parse_constant=lambda name: None)
        except (ValueError, RecursionError) as exc:
            raise ParseError(f"invalid JSON signature file: {exc}") from None
        signatures = document.get("signatures") if isinstance(document, dict) else None
        if not isinstance(signatures, list):
            raise ParseError("a JSON signature file needs a \"signatures\" list")
        for index, item in enumerate(signatures):
            if len(found.signatures) >= MAX_USER_SIGNATURES:
                # every further entry is dropped and counted, as in the PEiD format
                found.skip(f"more than {MAX_USER_SIGNATURES} signatures")
                found.skipped += len(signatures) - index - 1
                break
            _json_signature(item, index, found)
    else:
        if "signature" not in text.lower() or "[" not in text:
            raise ParseError("not a PEiD signature file (no [name] / signature = ... entries)")
        _parse_peid(text, found)
    return UserDatabase(source, tuple(found.signatures), found.skipped, found.first_problem)
