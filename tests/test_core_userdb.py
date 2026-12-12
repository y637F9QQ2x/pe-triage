from __future__ import annotations

import json

import pytest

from pe_triage.core import userdb as userdb_module
from pe_triage.core.errors import ParseError
from pe_triage.core.userdb import parse_user_database

#: A synthetic signature file in the PEiD-style text format.
PEID = """; comment line
[My packer 1.0 -> Me]
signature = B8 4D 59 ?? ?? 50 C3
ep_only = true

[Half nibble -> Someone]
signature = 4D 59 E9 ?? ?0
ep_only = false

[Broken]
signature = 60 GG

[No pattern]
ep_only = true

[Default ep only]
signature = AA BB
"""


def test_peid_files():
    database = parse_user_database(PEID, "userdb.txt")
    names = [item.name for item in database.signatures]
    assert names == ["My packer 1.0 -> Me", "Half nibble -> Someone", "Default ep only"]
    assert database.signatures[0].ep_only and not database.signatures[1].ep_only
    assert database.signatures[2].ep_only  # ep_only defaults to true
    assert all(item.category == "user" and item.confidence == 0.7 for item in database.signatures)
    assert database.skipped == 2
    assert "invalid byte pattern token 'GG'" in database.first_problem
    assert database.summary == ("3 user signature(s) from userdb.txt (2 skipped, first problem: signature 'Broken': "
                                "invalid byte pattern token 'GG')")
    assert parse_user_database(PEID.encode("utf-8")).signatures == database.signatures
    assert parse_user_database(b"\xef\xbb\xbf" + PEID.encode()).signatures == database.signatures
    assert parse_user_database("[X]\nsignature = 01\n").summary == "1 user signature(s) from the signature file"


def test_json_files():
    document = {"signatures": [
        {"name": "Mine", "category": "protector", "confidence": 0.9, "entry": "60 E8", "ep_only": False},
        {"name": "By section", "section": ".mine"},
        {"name": "By content", "category": "bundler", "content": "MYBUNDLE!"},
        {"name": "Bad category", "category": "virus", "section": ".x"},
        {"name": "Bad confidence", "confidence": 1.5, "section": ".x"},
        {"name": "Bad flag", "ep_only": "yes", "section": ".x"},
        {"name": "Bad entry", "entry": 5},
        {"name": "Bad pattern", "entry": "ZZ"},
        {"name": "Nothing"},
        {"category": "packer"},
        "not an object",
    ]}
    database = parse_user_database(json.dumps(document), "mine.json")
    assert [item.name for item in database.signatures] == ["Mine", "By section", "By content"]
    mine, section, content = database.signatures
    assert (mine.category, mine.confidence, mine.ep_only) == ("protector", 0.9, False)
    assert mine.pattern.values == (0x60, 0xE8)
    assert section.section == ".mine" and section.pattern is None
    assert content.content == b"MYBUNDLE!" and content.category == "bundler"
    assert database.skipped == 8


@pytest.mark.parametrize(
    "text, message",
    [("{not json", "invalid JSON"), ('{"other": []}', "needs a \"signatures\" list"), ("[]", "not a PEiD"),
     ("hello", "not a PEiD signature file"), (42, "must be text")],
)
def test_documents_that_are_not_databases(text, message):
    with pytest.raises(ParseError, match=message):
        parse_user_database(text)  # type: ignore[arg-type]


def test_limits(monkeypatch):
    monkeypatch.setattr(userdb_module, "MAX_USER_SIGNATURES", 1)
    database = parse_user_database("[A]\nsignature = 01\n[B]\nsignature = 02\n")
    assert len(database.signatures) == 1 and database.skipped == 1
    monkeypatch.setattr(userdb_module, "MAX_DATABASE_BYTES", 10)
    with pytest.raises(ParseError, match="larger than"):
        parse_user_database(b"[A]\nsignature = 01\n")
    with pytest.raises(ParseError, match="larger than"):
        parse_user_database("[A]\nsignature = 01\n")


def test_names_are_cleaned():
    database = parse_user_database("[\x01Name\twith tabs]\nsignature = 01\n[]\nsignature = 02\n")
    assert database.signatures[0].name == "Name with tabs"
    assert database.signatures[1].name == "signature at line 3"
