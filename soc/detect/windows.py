"""Sliding-window helpers shared by the detection rules.

Times are seconds since 1970 (the "t" column added by events_frame).
An "interval" is (start_time, end_time, row_labels).

Window edges are inclusive: with a 5-minute window, two events exactly
300.000 s apart are in the same window, 300.001 s apart are not.
"""

from __future__ import annotations

from collections import Counter

import pandas as pd

Interval = tuple[float, float, list]

# Rows are always ordered by time, then file, then line, so ties in one second
# keep the order they have in the log.
ORDER = ["t", "source_file", "line_no"]


def merge_intervals(intervals: list[Interval], max_span_minutes: float | None = None) -> list[Interval]:
    """Merge intervals that overlap or touch, so one attack gives one alert.

    Example: windows 10:00-10:05 and 10:03-10:08 become 10:00-10:08.
    With ``max_span_minutes``, a merge that would make the result longer than
    that starts a new interval instead.
    """
    cap = None if max_span_minutes is None else max_span_minutes * 60
    merged: list[list] = []  # [start, end, rows]; rows grow in place (fast for many merges)
    for start, end, rows in sorted(intervals, key=lambda iv: (iv[0], iv[1])):
        if merged and start <= merged[-1][1]:
            new_end = max(merged[-1][1], end)
            if cap is None or new_end - merged[-1][0] <= cap:
                merged[-1][1] = new_end
                merged[-1][2].extend(rows)
                continue
        merged.append([start, end, list(rows)])
    # Remove repeated rows and keep them in order.
    return [(s, e, sorted(set(rows))) for s, e, rows in merged]


def burst_windows(group: pd.DataFrame, minutes: float, threshold: int,
                  distinct: str | None = None, weight: str | None = None,
                  max_span_minutes: float | None = None,
                  also_distinct: tuple[str, int] | None = None) -> list[pd.DataFrame]:
    """Find bursts in one group of events (for example, one IP's failed logins).

    A window fires when, within ``minutes``, there are at least ``threshold``
    events. Options:
      distinct - count different values of this column instead of events
      weight   - count each row as this column's value (e.g. repeat_count)
      max_span_minutes - one alert never covers more than this; after that a
                         new alert starts with the rows that come next
      also_distinct - (column, n): the window must ALSO hold n different known
                      values of this column (empty values are not counted)

    Overlapping windows are merged. Returns one DataFrame of evidence rows per
    merged window.
    """
    group = group.sort_values(ORDER)
    times = group["t"].tolist()
    values = group[distinct].tolist() if distinct else None
    weights = [int(w) for w in group[weight]] if weight else [1] * len(times)
    extra_column, extra_min = also_distinct or (None, 0)
    extras = [None if pd.isna(v) else v for v in group[extra_column]] if extra_column else None
    limit = minutes * 60
    cap = None if max_span_minutes is None else max_span_minutes * 60

    windows: list[tuple[int, int]] = []  # merged (first_row, last_row) positions
    seen: Counter = Counter()  # value -> how many times it is in the current window
    seen_extra: Counter = Counter()  # the same for also_distinct
    total = 0                  # sum of weights in the current window
    lo = 0

    def add(i: int) -> None:
        nonlocal total
        total += weights[i]
        if values is not None:
            seen[values[i]] += 1
        if extras is not None and extras[i] is not None:
            seen_extra[extras[i]] += 1

    def drop(i: int) -> None:
        nonlocal total
        total -= weights[i]
        if values is not None:
            seen[values[i]] -= 1
            if seen[values[i]] == 0:
                del seen[values[i]]
        if extras is not None and extras[i] is not None:
            seen_extra[extras[i]] -= 1
            if seen_extra[extras[i]] == 0:
                del seen_extra[extras[i]]

    def big_enough() -> bool:
        size = len(seen) if values is not None else total
        return size >= threshold and len(seen_extra) >= extra_min

    for hi in range(len(times)):
        add(hi)
        # Drop events from the left until the window is short enough.
        while times[hi] - times[lo] > limit:
            drop(lo)
            lo += 1
        if not big_enough():
            continue
        # Overlaps the previous window in time? Then extend it instead of starting a new one,
        # unless that would make the alert longer than the cap.
        if windows and times[lo] <= times[windows[-1][1]]:
            first, last = windows[-1]
            if cap is None or times[hi] - times[first] <= cap:
                windows[-1] = (first, hi)
                continue
            # The alert is full: the next one may only use rows after it.
            while lo <= last:
                drop(lo)
                lo += 1
            if not big_enough():
                continue
        windows.append((lo, hi))

    return [group.iloc[first:last + 1] for first, last in windows]


def chunk_by_span(group: pd.DataFrame, max_span_minutes: float) -> list[pd.DataFrame]:
    """Split rows into runs that each last at most ``max_span_minutes``.

    Used for "any X" rules (e.g. any root login), so 50 logins in an hour
    give one alert, not 50.
    """
    group = group.sort_values(ORDER)
    times = group["t"].tolist()
    chunks: list[pd.DataFrame] = []
    first = 0
    for i in range(1, len(times) + 1):
        if i == len(times) or times[i] - times[first] > max_span_minutes * 60:
            chunks.append(group.iloc[first:i])
            first = i
    return chunks
