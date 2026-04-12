"""Anomaly detection using statistical methods.

Methods:
- Z-score: classic threshold-based detection
- MAD (Median Absolute Deviation): robust to outliers
- EWMA (Exponentially Weighted Moving Average): trend-sensitive
- Sliding window: localized anomaly detection
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta

from ..models import AnomalyReport, LogEntry
from ..utils import is_error_level


def analyze_anomalies(
    entries: list[LogEntry],
    z_threshold: float = 2.5,
) -> list[AnomalyReport]:
    """Detect anomalies in log entries using multiple statistical methods.

    Combines Z-score, MAD, EWMA, and sliding window approaches for
    robust anomaly detection without external dependencies.

    Args:
        entries: Parsed log entries.
        z_threshold: Z-score threshold for anomaly detection (default 2.5).

    Returns:
        List of detected anomalies.
    """
    anomalies: list[AnomalyReport] = []

    timed = [e for e in entries if e.timestamp is not None]
    if len(timed) < 10:
        return anomalies

    timed.sort(key=lambda e: e.timestamp)  # type: ignore[arg-type]

    anomalies.extend(_detect_rate_anomalies(timed, z_threshold))
    anomalies.extend(_detect_mad_anomalies(timed))
    anomalies.extend(_detect_ewma_anomalies(timed))
    anomalies.extend(_detect_sliding_window_anomalies(timed))
    anomalies.extend(_detect_new_error_types(timed))

    # Deduplicate: if two methods flag the same hour, keep the higher-severity one
    anomalies = _deduplicate_anomalies(anomalies)

    return anomalies

def _detect_rate_anomalies(
    entries: list[LogEntry],
    z_threshold: float,
) -> list[AnomalyReport]:
    """Detect unusual error rates using Z-score."""
    anomalies: list[AnomalyReport] = []

    # Bucket by hour
    hourly: dict[datetime, dict[str, int]] = defaultdict(lambda: {"total": 0, "errors": 0})

    for e in entries:
        if e.timestamp is None:
            continue
        bucket = e.timestamp.replace(minute=0, second=0, microsecond=0)
        hourly[bucket]["total"] += 1
        if is_error_level(e.level):
            hourly[bucket]["errors"] += 1

    if len(hourly) < 3:
        return anomalies

    # Calculate Z-scores for error counts
    error_counts = [v["errors"] for v in hourly.values()]
    mean, std = _mean_std(error_counts)

    if std == 0:
        return anomalies

    for bucket_time, counts in sorted(hourly.items()):
        z = (counts["errors"] - mean) / std
        if abs(z) >= z_threshold:
            severity = "high" if abs(z) >= 4 else "medium" if abs(z) >= 3 else "low"
            if z > 0:
                anomalies.append(
                    AnomalyReport(
                        anomaly_type="spike",
                        description=f"Error spike at {bucket_time.isoformat()}: {counts['errors']} errors (expected ~{mean:.0f})",
                        severity=severity,
                        timestamp=bucket_time,
                        metric="hourly_errors",
                        expected_value=mean,
                        actual_value=float(counts["errors"]),
                        z_score=round(z, 2),
                    )
                )
            else:
                anomalies.append(
                    AnomalyReport(
                        anomaly_type="drop",
                        description=f"Unusual quiet period at {bucket_time.isoformat()}: {counts['errors']} errors (expected ~{mean:.0f})",
                        severity="low",
                        timestamp=bucket_time,
                        metric="hourly_errors",
                        expected_value=mean,
                        actual_value=float(counts["errors"]),
                        z_score=round(z, 2),
                    )
                )

    # Also check total traffic anomalies
    total_counts = [v["total"] for v in hourly.values()]
    mean_total, std_total = _mean_std(total_counts)

    if std_total > 0:
        for bucket_time, counts in sorted(hourly.items()):
            z = (counts["total"] - mean_total) / std_total
            if z >= z_threshold:
                anomalies.append(
                    AnomalyReport(
                        anomaly_type="spike",
                        description=f"Traffic spike at {bucket_time.isoformat()}: {counts['total']} entries (expected ~{mean_total:.0f})",
                        severity="medium" if z >= 3 else "low",
                        timestamp=bucket_time,
                        metric="hourly_total",
                        expected_value=mean_total,
                        actual_value=float(counts["total"]),
                        z_score=round(z, 2),
                    )
                )
            elif z <= -z_threshold:
                anomalies.append(
                    AnomalyReport(
                        anomaly_type="drop",
                        description=f"Traffic drop at {bucket_time.isoformat()}: {counts['total']} entries (expected ~{mean_total:.0f})",
                        severity="medium" if z <= -3 else "low",
                        timestamp=bucket_time,
                        metric="hourly_total",
                        expected_value=mean_total,
                        actual_value=float(counts["total"]),
                        z_score=round(z, 2),
                    )
                )

    return anomalies

def _detect_mad_anomalies(entries: list[LogEntry]) -> list[AnomalyReport]:
    """Detect anomalies using Median Absolute Deviation (MAD).

    MAD is more robust to outliers than Z-score — a single extreme spike
    won't inflate the standard deviation and mask other anomalies.
    """
    anomalies: list[AnomalyReport] = []

    hourly: dict[datetime, int] = defaultdict(int)
    for e in entries:
        if e.timestamp is None:
            continue
        bucket = e.timestamp.replace(minute=0, second=0, microsecond=0)
        if is_error_level(e.level):
            hourly[bucket] += 1

    if len(hourly) < 5:
        return anomalies

    counts = sorted(hourly.values())
    median = _median(counts)
    deviations = sorted(abs(c - median) for c in counts)
    mad = _median(deviations)

    if mad == 0:
        return anomalies

    # Modified Z-score using MAD (consistency constant 0.6745 for normal distribution)
    for bucket_time, count in sorted(hourly.items()):
        modified_z = 0.6745 * (count - median) / mad
        if modified_z > 3.5:
            anomalies.append(
                AnomalyReport(
                    anomaly_type="spike",
                    description=f"MAD anomaly at {bucket_time.isoformat()}: {count} errors (median {median:.0f}, MAD-z {modified_z:.1f})",
                    severity="high" if modified_z > 5 else "medium",
                    timestamp=bucket_time,
                    metric="hourly_errors_mad",
                    expected_value=median,
                    actual_value=float(count),
                    z_score=round(modified_z, 2),
                )
            )

    return anomalies


def _detect_ewma_anomalies(
    entries: list[LogEntry],
    alpha: float = 0.3,
    threshold_multiplier: float = 3.0,
) -> list[AnomalyReport]:
    """Detect anomalies using Exponentially Weighted Moving Average (EWMA).

    EWMA adapts to trends — it catches sudden deviations from the
    recent baseline rather than the global mean, making it effective
    for logs where the "normal" rate changes over time.
    """
    anomalies: list[AnomalyReport] = []

    hourly: dict[datetime, int] = defaultdict(int)
    for e in entries:
        if e.timestamp is None:
            continue
        bucket = e.timestamp.replace(minute=0, second=0, microsecond=0)
        if is_error_level(e.level):
            hourly[bucket] += 1

    if len(hourly) < 5:
        return anomalies

    sorted_hours = sorted(hourly.items())
    values = [count for _, count in sorted_hours]

    # Compute EWMA and EWMA variance
    ewma = float(values[0])
    ewma_var = 0.0

    for i in range(1, len(values)):
        bucket_time = sorted_hours[i][0]
        actual = float(values[i])

        deviation = actual - ewma
        ewma_var = (1 - alpha) * (ewma_var + alpha * deviation * deviation)
        ewma_std = math.sqrt(ewma_var) if ewma_var > 0 else 1.0

        if ewma_std > 0 and abs(deviation) > threshold_multiplier * ewma_std:
            direction = "spike" if deviation > 0 else "drop"
            severity = "high" if abs(deviation) > 5 * ewma_std else "medium"
            anomalies.append(
                AnomalyReport(
                    anomaly_type=direction,
                    description=f"EWMA {direction} at {bucket_time.isoformat()}: {actual:.0f} errors (EWMA expected ~{ewma:.0f}, deviation {deviation / ewma_std:.1f}σ)",
                    severity=severity,
                    timestamp=bucket_time,
                    metric="hourly_errors_ewma",
                    expected_value=round(ewma, 2),
                    actual_value=actual,
                    z_score=round(deviation / ewma_std, 2),
                )
            )

        # Update EWMA
        ewma = alpha * actual + (1 - alpha) * ewma

    return anomalies


def _detect_sliding_window_anomalies(
    entries: list[LogEntry],
    window_size: int = 3,
) -> list[AnomalyReport]:
    """Detect localized anomalies using a sliding window.

    Compares each hour's error count against its immediate neighbors
    rather than the global distribution. Catches anomalies that are
    normal globally but unusual in their local context.
    """
    anomalies: list[AnomalyReport] = []

    hourly: dict[datetime, int] = defaultdict(int)
    for e in entries:
        if e.timestamp is None:
            continue
        bucket = e.timestamp.replace(minute=0, second=0, microsecond=0)
        if is_error_level(e.level):
            hourly[bucket] += 1

    sorted_hours = sorted(hourly.items())
    if len(sorted_hours) < window_size * 2 + 1:
        return anomalies

    values = [count for _, count in sorted_hours]

    for i in range(window_size, len(values) - window_size):
        window = values[i - window_size: i] + values[i + 1: i + window_size + 1]
        local_mean, local_std = _mean_std(window)

        if local_std == 0:
            continue

        z = (values[i] - local_mean) / local_std
        if abs(z) > 3.0 and values[i] >= 3:
            bucket_time = sorted_hours[i][0]
            direction = "spike" if z > 0 else "drop"
            anomalies.append(
                AnomalyReport(
                    anomaly_type=direction,
                    description=f"Local {direction} at {bucket_time.isoformat()}: {values[i]} errors vs neighbors avg {local_mean:.0f}",
                    severity="medium" if abs(z) > 4 else "low",
                    timestamp=bucket_time,
                    metric="hourly_errors_local",
                    expected_value=round(local_mean, 2),
                    actual_value=float(values[i]),
                    z_score=round(z, 2),
                )
            )

    return anomalies


def _deduplicate_anomalies(anomalies: list[AnomalyReport]) -> list[AnomalyReport]:
    """Remove duplicate anomalies for the same timestamp, keeping the highest severity."""
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}

    best: dict[tuple, AnomalyReport] = {}
    for a in anomalies:
        key = (a.timestamp, a.anomaly_type)
        existing = best.get(key)
        if existing is None or severity_rank.get(a.severity, 0) > severity_rank.get(existing.severity, 0):
            best[key] = a

    return sorted(best.values(), key=lambda a: (a.timestamp or datetime.min, a.anomaly_type))


def _detect_new_error_types(entries: list[LogEntry]) -> list[AnomalyReport]:
    """Detect error messages that only appear in the latter portion of logs."""
    anomalies: list[AnomalyReport] = []
    errors = [e for e in entries if is_error_level(e.level) and e.timestamp]
    if len(errors) < 10:
        return anomalies

    timestamps = [e.timestamp for e in errors]
    total_span = (max(timestamps) - min(timestamps)).total_seconds()  # type: ignore[arg-type]
    if total_span < 300:
        return anomalies

    midpoint = min(timestamps) + timedelta(seconds=total_span / 2)  # type: ignore[operator]

    from .error_analyzer import _normalize_message

    first_half_msgs = set()
    second_half_msgs: dict[str, LogEntry] = {}

    for e in errors:
        key = _normalize_message(e.message)
        if e.timestamp < midpoint:  # type: ignore[operator]
            first_half_msgs.add(key)
        else:
            if key not in second_half_msgs:
                second_half_msgs[key] = e

    new_errors = {k: v for k, v in second_half_msgs.items() if k not in first_half_msgs}

    for msg, entry in list(new_errors.items())[:10]:
        anomalies.append(
            AnomalyReport(
                anomaly_type="new_error",
                description=f"New error type appeared: {msg[:120]}",
                severity="medium",
                timestamp=entry.timestamp,
                metric="error_type",
            )
        )

    return anomalies

def _mean_std(values: Sequence[int | float]) -> tuple[float, float]:
    """Calculate mean and standard deviation."""
    if not values:
        return 0.0, 0.0
    n = len(values)
    mean = sum(values) / n
    if n < 2:
        return mean, 0.0
    variance = sum((x - mean) ** 2 for x in values) / (n - 1)
    return mean, math.sqrt(variance)


def _median(values: Sequence[int | float]) -> float:
    """Calculate median of a list of values."""
    if not values:
        return 0.0
    s = sorted(values)
    n = len(s)
    if n % 2 == 1:
        return float(s[n // 2])
    return (s[n // 2 - 1] + s[n // 2]) / 2.0