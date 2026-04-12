"""Timeline analysis — bucket log events by time."""

from __future__ import annotations

from datetime import datetime, timedelta

from ..models import LogEntry, LogLevel, TimelineBucket
from ..utils import is_error_level, is_warning_level


def analyze_timeline(
    entries: list[LogEntry],
    bucket_minutes: int = 60,
) -> list[TimelineBucket]:
    """Bucket log entries by time and compute per-bucket metrics.

    Args:
        entries: Parsed log entries (with timestamps).
        bucket_minutes: Width of each time bucket in minutes.

    Returns:
        Sorted list of TimelineBucket objects.
    """
    timed = [e for e in entries if e.timestamp is not None]
    if not timed:
        return []

    timed.sort(key=lambda e: e.timestamp)  # type: ignore[arg-type]

    delta = timedelta(minutes=bucket_minutes)

    # Determine bucket boundaries
    first_ts = timed[0].timestamp
    last_ts = timed[-1].timestamp

    # Align to bucket boundary
    start = first_ts.replace(minute=0, second=0, microsecond=0)  # type: ignore[union-attr]

    buckets: dict[datetime, TimelineBucket] = {}
    current = start
    while current <= last_ts:  # type: ignore[operator]
        buckets[current] = TimelineBucket(
            start=current,
            end=current + delta,
        )
        current += delta

    # Fill buckets
    for entry in timed:
        ts = entry.timestamp
        # Find the right bucket
        bucket_key = start
        for bk in sorted(buckets.keys()):
            if ts >= bk and ts < bk + delta:  # type: ignore[operator]
                bucket_key = bk
                break

        bucket = buckets.get(bucket_key)
        if bucket is None:
            continue

        bucket.total += 1
        if is_error_level(entry.level):
            bucket.errors += 1
        elif is_warning_level(entry.level):
            bucket.warnings += 1
        elif entry.level == LogLevel.INFO:
            bucket.info += 1
        elif entry.level == LogLevel.DEBUG:
            bucket.debug += 1

    # Compute error rates
    result = []
    for bucket in sorted(buckets.values(), key=lambda b: b.start):
        if bucket.total > 0:
            bucket.error_rate = round(bucket.errors / bucket.total, 4)
        result.append(bucket)

    return result

def find_peak_hours(timeline: list[TimelineBucket], top_n: int = 3) -> list[dict]:
    """Find the busiest time buckets."""
    sorted_buckets = sorted(timeline, key=lambda b: b.total, reverse=True)
    return [
        {
            "time": b.start.isoformat(),
            "total": b.total,
            "errors": b.errors,
            "error_rate": b.error_rate,
        }
        for b in sorted_buckets[:top_n]
    ]


def find_error_spikes(timeline: list[TimelineBucket]) -> list[dict]:
    """Find time buckets with unusually high error rates."""
    if not timeline:
        return []

    error_rates = [b.error_rate for b in timeline if b.total > 0]
    if not error_rates:
        return []

    mean = sum(error_rates) / len(error_rates)
    spikes = []

    for b in timeline:
        if b.total > 0 and b.error_rate > mean * 2 and b.errors >= 3:
            spikes.append({
                "time": b.start.isoformat(),
                "error_rate": b.error_rate,
                "errors": b.errors,
                "total": b.total,
                "ratio_to_mean": round(b.error_rate / mean, 1) if mean > 0 else 0,
            })

    return spikes