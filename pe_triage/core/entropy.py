"""Shannon entropy of byte strings and of PE sections (bits per byte, 0.0 to 8.0).

Byte values are counted with :class:`collections.Counter`, whose counting
loop is implemented in C (about 50 MB/s; 256 passes of ``bytes.count`` were
measured five times slower).  :func:`range_entropies` counts every byte of
the file once even when it needs the entropy of many overlapping ranges and
of the whole file: the file is split at all range boundaries, each piece is
counted once and the counts of a range are the difference of two prefix sums.
"""

from __future__ import annotations

import bisect
import collections
import math
from typing import Iterable, List, Sequence, Tuple

from .reader import Buffer, ByteReader

__all__ = ["shannon_entropy", "section_entropy", "region_entropy", "histogram", "entropy_of_counts",
           "range_entropies"]

_CHUNK = 1 << 20


def histogram(data: Buffer) -> List[int]:
    """Occurrences of each byte value 0-255 in ``data``."""
    view = ByteReader(data).view
    counter: collections.Counter = collections.Counter()
    for start in range(0, len(view), _CHUNK):
        counter.update(bytes(view[start:start + _CHUNK]))
    return [counter.get(value, 0) for value in range(256)]


def entropy_of_counts(counts: Sequence[int]) -> float:
    """Entropy of a byte histogram; values are summed in ascending byte order (reproducible bit for bit)."""
    size = sum(counts)
    if size <= 0:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / size
            entropy -= probability * math.log2(probability)
    return max(0.0, min(8.0, entropy))


def shannon_entropy(data: Buffer) -> float:
    """Shannon entropy of ``data`` in bits per byte; 0.0 for empty input."""
    return entropy_of_counts(histogram(data))


def region_entropy(data: Buffer, start: int, end: int) -> float:
    """Entropy of ``data[start:end]`` with the bounds clamped to the buffer."""
    view = ByteReader(data).view
    start = max(0, min(start, len(view)))
    end = max(start, min(end, len(view)))
    return shannon_entropy(view[start:end])


def section_entropy(data: Buffer, sections: Iterable[object]) -> List[Tuple[str, float]]:
    """``(name, entropy)`` of the raw data of every section, in table order.

    ``sections`` holds objects with ``name``, ``pointer_to_raw_data`` and
    ``size_of_raw_data`` attributes (such as :class:`~.pe_parser.Section`).
    Raw data is clamped to the end of the file; a section without file data
    has entropy 0.0.  (Triage uses :meth:`PEInfo.section_raw_range`, which
    also rounds the raw pointer down to 512 bytes as the loader does.)
    """
    view = ByteReader(data).view
    results: List[Tuple[str, float]] = []
    for section in sections:
        start = int(getattr(section, "pointer_to_raw_data"))
        size = int(getattr(section, "size_of_raw_data"))
        results.append((str(getattr(section, "name")), region_entropy(view, start, start + size)))
    return results


def range_entropies(data: Buffer, ranges: Sequence[Tuple[int, int]]) -> Tuple[List[float], float]:
    """Entropy of every ``[start, end)`` range and of the whole buffer, counting each byte once."""
    view = ByteReader(data).view
    size = len(view)
    clamped = [(max(0, min(start, size)), max(0, min(max(start, end), size))) for start, end in ranges]
    points = sorted({0, size} | {point for pair in clamped for point in pair})
    prefix: List[List[int]] = [[0] * 256]
    for left, right in zip(points, points[1:]):
        counts = histogram(view[left:right])
        prefix.append([total + count for total, count in zip(prefix[-1], counts)])
    values = []
    for start, end in clamped:
        low, high = bisect.bisect_left(points, start), bisect.bisect_left(points, end)
        values.append(entropy_of_counts([b - a for a, b in zip(prefix[low], prefix[high])]) if end > start else 0.0)
    return values, entropy_of_counts(prefix[-1])
