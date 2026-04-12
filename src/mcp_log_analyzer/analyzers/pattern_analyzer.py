"""Pattern detection in log files."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from ..models import LogEntry, PatternMatch
from ..utils import is_error_level, truncate


def analyze_patterns(entries: list[LogEntry]) -> list[PatternMatch]:
    """Detect repeating patterns, storms, and degradation in log entries.

    Args:
        entries: Parsed log entries (should be sorted by timestamp).

    Returns:
        List of detected patterns.
    """
    patterns: list[PatternMatch] = []

    # Only analyze entries with timestamps
    timed = [e for e in entries if e.timestamp is not None]
    if len(timed) < 5:
        return patterns

    timed.sort(key=lambda e: e.timestamp)  # type: ignore[arg-type]

    patterns.extend(_detect_error_storms(timed))
    patterns.extend(_detect_periodic_errors(timed))
    patterns.extend(_detect_degradation(timed))
    patterns.extend(_detect_repeated_bursts(timed))

    return patterns

def _detect_error_storms(entries: list[LogEntry]) -> list[PatternMatch]:
    """Detect sudden spikes in error rate (error storms)."""
    patterns: list[PatternMatch] = []
    errors = [e for e in entries if is_error_level(e.level)]
    if len(errors) < 5:
        return patterns

    # Bucket errors into 1-minute windows
    buckets: dict[datetime, list[LogEntry]] = defaultdict(list)
    for e in errors:
        ts = e.timestamp
        if ts is None:
            continue
        bucket_key = ts.replace(second=0, microsecond=0)
        buckets[bucket_key].append(e)

    if not buckets:
        return patterns

    counts = [len(v) for v in buckets.values()]
    if not counts:
        return patterns

    mean = sum(counts) / len(counts)
    if mean == 0:
        return patterns

    # Find buckets with 3x+ the average error rate
    for bucket_time, bucket_entries in buckets.items():
        if len(bucket_entries) >= max(mean * 3, 5):
            patterns.append(
                PatternMatch(
                    pattern_type="storm",
                    description=f"Error storm at {bucket_time.isoformat()}: {len(bucket_entries)} errors in 1 minute (avg: {mean:.1f})",
                    affected_lines=len(bucket_entries),
                    confidence=min(1.0, len(bucket_entries) / (mean * 3)),
                    sample_entries=[truncate(e.message) for e in bucket_entries[:3]],
                )
            )

    return patterns

def _detect_periodic_errors(entries: list[LogEntry]) -> list[PatternMatch]:
    """Detect errors that occur at regular intervals (e.g., cron jobs)."""
    patterns: list[PatternMatch] = []
    errors = [e for e in entries if is_error_level(e.level) and e.timestamp]

    # Group errors by normalized message
    from .error_analyzer import _normalize_message
    msg_groups: dict[str, list[datetime]] = defaultdict(list)
    for e in errors:
        key = _normalize_message(e.message)
        msg_groups[key].append(e.timestamp)  # type: ignore[arg-type]

    for msg, timestamps in msg_groups.items():
        if len(timestamps) < 3:
            continue

        timestamps.sort()
        intervals = [
            (timestamps[i + 1] - timestamps[i]).total_seconds()
            for i in range(len(timestamps) - 1)
        ]

        if not intervals:
            continue

        mean_interval = sum(intervals) / len(intervals)
        if mean_interval < 10:  # Skip very rapid errors (storms, not periodic)
            continue

        # Check if intervals are consistent (low variance)
        variance = sum((iv - mean_interval) ** 2 for iv in intervals) / len(intervals)
        std_dev = variance ** 0.5

        # Coefficient of variation < 0.3 means relatively regular
        if mean_interval > 0 and std_dev / mean_interval < 0.3:
            from ..utils import format_duration
            patterns.append(
                PatternMatch(
                    pattern_type="periodic",
                    description=f"Recurring error every ~{format_duration(mean_interval)}: {truncate(msg, 80)}",
                    frequency=format_duration(mean_interval),
                    affected_lines=len(timestamps),
                    confidence=max(0.0, 1.0 - std_dev / mean_interval),
                    sample_entries=[truncate(msg, 120)],
                )
            )

    return patterns

def _detect_degradation(entries: list[LogEntry]) -> list[PatternMatch]:
    """Detect gradual increase in error rate over time."""
    patterns: list[PatternMatch] = []
    errors = [e for e in entries if is_error_level(e.level) and e.timestamp]
    if len(errors) < 10:
        return patterns

    timestamps = sorted(e.timestamp for e in errors)  # type: ignore[arg-type]
    total_span = (timestamps[-1] - timestamps[0]).total_seconds()
    if total_span < 600:  # Need at least 10 minutes of data
        return patterns

    midpoint = timestamps[0] + timedelta(seconds=total_span / 2)
    first_half = [t for t in timestamps if t < midpoint]
    second_half = [t for t in timestamps if t >= midpoint]

    if not first_half or not second_half:
        return patterns

    first_rate = len(first_half) / (total_span / 2)
    second_rate = len(second_half) / (total_span / 2)

    if second_rate > first_rate * 1.5 and second_rate > 0.1:
        patterns.append(
            PatternMatch(
                pattern_type="degradation",
                description=f"Error rate increasing: {first_rate:.2f}/s → {second_rate:.2f}/s (first half vs second half)",
                affected_lines=len(errors),
                confidence=min(1.0, (second_rate / first_rate - 1) / 2),
            )
        )

    return patterns

def _detect_repeated_bursts(entries: list[LogEntry]) -> list[PatternMatch]:
    """Detect repeated short bursts of the same error."""
    patterns: list[PatternMatch] = []
    errors = [e for e in entries if is_error_level(e.level) and e.timestamp]
    if len(errors) < 6:
        return patterns

    from .error_analyzer import _normalize_message
    msg_groups: dict[str, list[datetime]] = defaultdict(list)
    for e in errors:
        key = _normalize_message(e.message)
        msg_groups[key].append(e.timestamp)  # type: ignore[arg-type]

    for msg, timestamps in msg_groups.items():
        if len(timestamps) < 6:
            continue

        timestamps.sort()
        # Look for clusters: groups of 3+ errors within 30 seconds
        clusters: list[list[datetime]] = []
        current_cluster: list[datetime] = [timestamps[0]]

        for i in range(1, len(timestamps)):
            if (timestamps[i] - timestamps[i - 1]).total_seconds() <= 30:
                current_cluster.append(timestamps[i])
            else:
                if len(current_cluster) >= 3:
                    clusters.append(current_cluster)
                current_cluster = [timestamps[i]]

        if len(current_cluster) >= 3:
            clusters.append(current_cluster)

        if len(clusters) >= 2:
            patterns.append(
                PatternMatch(
                    pattern_type="burst",
                    description=f"{len(clusters)} bursts of '{truncate(msg, 60)}' ({sum(len(c) for c in clusters)} total errors)",
                    affected_lines=sum(len(c) for c in clusters),
                    confidence=min(1.0, len(clusters) / 5),
                    sample_entries=[truncate(msg, 120)],
                )
            )

    return patterns