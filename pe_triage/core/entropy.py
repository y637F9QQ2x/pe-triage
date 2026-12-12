"""Shannon entropy of byte strings and of PE sections (bits per byte, 0.0 to 8.0).

Byte values are counted with :class:`collections.Counter`, whose counting
loop is implemented in C (about 50 MB/s; 256 passes of ``bytes.count`` were
measured five times slower).  :func:`range_entropies` counts every byte of
the file once even when it needs the entropy of many overlapping ranges and
of the whole file: the file is split at all range boundaries, each piece is
counted once and the counts of a range are the difference of two prefix sums.
:func:`span_entropies` does the same for the ranges alone and reads only the
bytes some range covers.

The counting functions take an optional ``poll`` callable that is called
after every full MiB counted (data is counted in 1 MiB chunks), so a caller
can report progress or cancel (an exception it raises propagates) while large
buffers are counted; buffers below 1 MiB never call it.
"""

from __future__ import annotations

import bisect
import collections
import math
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .reader import Buffer, ByteReader

__all__ = ["shannon_entropy", "section_entropy", "region_entropy", "histogram", "entropy_of_counts",
           "range_entropies", "span_entropies"]

_CHUNK = 1 << 20

Poll = Callable[[], None]


def _count(view: memoryview, poll: Optional[Poll], counted: int) -> Tuple[List[int], int]:
    """Histogram of ``view`` and the new running total; ``poll`` runs whenever the total passes a MiB."""
    counter: collections.Counter = collections.Counter()
    for start in range(0, len(view), _CHUNK):
        chunk = bytes(view[start:start + _CHUNK])
        counter.update(chunk)
        before, counted = counted, counted + len(chunk)
        if poll is not None and counted // _CHUNK > before // _CHUNK:
            poll()
    return [counter.get(value, 0) for value in range(256)], counted


def histogram(data: Buffer, poll: Optional[Poll] = None) -> List[int]:
    """Occurrences of each byte value 0-255 in ``data`` (``poll`` is called after every full MiB)."""
    return _count(ByteReader(data).view, poll, 0)[0]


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


def _clamp(size: int, ranges: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    return [(max(0, min(start, size)), max(0, min(max(start, end), size))) for start, end in ranges]


def _range_values(clamped: Sequence[Tuple[int, int]], points: Sequence[int],
                  prefix: Sequence[Sequence[int]]) -> List[float]:
    values = []
    for start, end in clamped:
        low, high = bisect.bisect_left(points, start), bisect.bisect_left(points, end)
        values.append(entropy_of_counts([b - a for a, b in zip(prefix[low], prefix[high])]) if end > start else 0.0)
    return values


def range_entropies(data: Buffer, ranges: Sequence[Tuple[int, int]],
                    poll: Optional[Poll] = None) -> Tuple[List[float], float]:
    """Entropy of every ``[start, end)`` range and of the whole buffer, counting each byte once."""
    view = ByteReader(data).view
    size = len(view)
    clamped = _clamp(size, ranges)
    points = sorted({0, size} | {point for pair in clamped for point in pair})
    prefix: List[List[int]] = [[0] * 256]
    counted = 0
    for left, right in zip(points, points[1:]):
        counts, counted = _count(view[left:right], poll, counted)
        prefix.append([total + count for total, count in zip(prefix[-1], counts)])
    return _range_values(clamped, points, prefix), entropy_of_counts(prefix[-1])


def span_entropies(data: Buffer, ranges: Sequence[Tuple[int, int]], poll: Optional[Poll] = None) -> List[float]:
    """Entropy of every ``[start, end)`` range, reading only the bytes some range covers.

    The values are bit for bit those of ``range_entropies(data, ranges)[0]``
    (same clamping, same counts), but the buffer is split only at the range
    boundaries and pieces no range covers are not read, so the work is
    bounded by the union of the ranges instead of the whole buffer.
    """
    view = ByteReader(data).view
    clamped = _clamp(len(view), ranges)
    points = sorted({point for pair in clamped for point in pair})
    depth_change: Dict[int, int] = {}
    for start, end in clamped:
        if end > start:
            depth_change[start] = depth_change.get(start, 0) + 1
            depth_change[end] = depth_change.get(end, 0) - 1
    prefix: List[List[int]] = [[0] * 256]
    depth = 0
    counted = 0
    for left, right in zip(points, points[1:]):
        depth += depth_change.get(left, 0)
        if depth > 0:
            counts, counted = _count(view[left:right], poll, counted)
            prefix.append([total + count for total, count in zip(prefix[-1], counts)])
        else:
            prefix.append(prefix[-1])  # not covered by any range: never part of a difference
    return _range_values(clamped, points, prefix)
