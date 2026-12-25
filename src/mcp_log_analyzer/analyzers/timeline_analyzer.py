"""Timeline analysis — bucket log events by time."""

from __future__ import annotations

from datetime import timedelta

from ..models import LogEntry, LogLevel, TimelineBucket
from ..utils import is_error_level, is_warning_level

MAX_BUCKETS = 100_000  # already about 20 MB of JSON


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

    count = (last_ts - start) // delta + 1  # type: ignore[operator]
    if count > MAX_BUCKETS:
        raise ValueError(
            f"log runs from {first_ts} to {last_ts}, which needs {count:,} buckets of "
            f"{bucket_minutes} minutes (limit {MAX_BUCKETS:,}). Use a larger bucket_minutes, "
            "or check for lines with a wrong or missing year"
        )

    buckets: list[TimelineBucket] = []
    current = start
    while current <= last_ts:  # type: ignore[operator]
        buckets.append(TimelineBucket(
            start=current,
            end=current + delta,
        ))
        current += delta

    # Fill buckets
    for entry in timed:
        # Buckets run from start with no gaps, so the time offset gives the index
        bucket = buckets[(entry.timestamp - start) // delta]  # type: ignore[operator]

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
    for bucket in buckets:
        if bucket.total > 0:
            bucket.error_rate = round(bucket.errors / bucket.total, 4)

    return buckets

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