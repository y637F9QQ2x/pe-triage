"""Seeded random bytes for tests that need incompressible data.

Overlay classification keys on short magics (``0\\x82`` is PKCS#7, ``BZh`` is
bzip2, ``#!`` a script launcher), so random data could change an overlay's
kind once in a few thousand runs, and a failure could not be replayed.
:func:`noise` is reproducible and refuses seeds whose bytes start like a
known file type, so a changed seed cannot bring that back.
"""

from __future__ import annotations

import random

from pe_triage.core.overlay import MAGICS

#: Prefixes that give data a known overlay type (or look like a PE image).
PREFIXES = tuple(magic for magic, _, _ in MAGICS) + (b"0\x82", b"#!", b"MZ")


def noise(seed: int, size: int) -> bytes:
    """``size`` reproducible random bytes for ``seed``; fails for a seed whose bytes start like a file type."""
    data = random.Random(seed).randbytes(size)
    assert not any(data.startswith(prefix) for prefix in PREFIXES), f"seed {seed} gives a known magic; pick another"
    return data
