"""Sliding-window helpers shared by the detection rules.

Times are seconds since 1970 (the "t" column added by events_frame).
An "interval" is (start_time, end_time, row_positions).
"""

from __future__ import annotations

from collections import Counter

import pandas as pd

Interval = tuple[float, float, list[int]]


def merge_intervals(intervals: list[Interval]) -> list[Interval]:
    """Merge intervals that overlap or touch, so one attack gives one alert.

    Example: windows 10:00-10:05 and 10:03-10:08 become 10:00-10:08.
    """
    merged: list[Interval] = []
    for start, end, rows in sorted(intervals, key=lambda iv: (iv[0], iv[1])):
        if merged and start <= merged[-1][1]:
            prev_start, prev_end, prev_rows = merged[-1]
            merged[-1] = (prev_start, max(prev_end, end), prev_rows + rows)
        else:
            merged.append((start, end, list(rows)))
    # Remove repeated rows and keep them in order.
    return [(s, e, sorted(set(rows))) for s, e, rows in merged]


def burst_windows(group: pd.DataFrame, minutes: float, threshold: int,
                  distinct: str | None = None) -> list[pd.DataFrame]:
    """Find bursts in one group of events (for example, one IP's failed logins).

    A window fires when, within ``minutes``, there are at least ``threshold``
    events (or, if ``distinct`` is a column name, that many different values
    in that column). Overlapping windows are merged. Returns one DataFrame of
    evidence rows per merged window.
    """
    group = group.sort_values(["t", "line_no"])
    times = group["t"].tolist()
    values = group[distinct].tolist() if distinct else None
    limit = minutes * 60

    windows: list[tuple[int, int]] = []  # merged (first_row, last_row) positions
    seen: Counter = Counter()  # value -> how many times it is in the current window
    lo = 0
    for hi in range(len(times)):
        if values is not None:
            seen[values[hi]] += 1
        # Drop events from the left until the window is short enough.
        while times[hi] - times[lo] > limit:
            if values is not None:
                seen[values[lo]] -= 1
                if seen[values[lo]] == 0:
                    del seen[values[lo]]
            lo += 1
        size = len(seen) if values is not None else hi - lo + 1
        if size < threshold:
            continue
        # Overlaps the previous window in time? Then extend it instead of starting a new one.
        if windows and times[lo] <= times[windows[-1][1]]:
            windows[-1] = (windows[-1][0], hi)
        else:
            windows.append((lo, hi))

    return [group.iloc[first:last + 1] for first, last in windows]
