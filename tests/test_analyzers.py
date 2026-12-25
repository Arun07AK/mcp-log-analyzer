"""Tests for log analyzers."""

from datetime import datetime, timedelta

import pytest

from mcp_log_analyzer.models import LogEntry, LogLevel
from mcp_log_analyzer.analyzers.error_analyzer import analyze_errors, categorize_error, _normalize_message
from mcp_log_analyzer.analyzers.pattern_analyzer import analyze_patterns
from mcp_log_analyzer.analyzers.anomaly_analyzer import analyze_anomalies
from mcp_log_analyzer.analyzers.timeline_analyzer import analyze_timeline, find_peak_hours


def _make_entry(
    line: int = 1,
    level: LogLevel = LogLevel.ERROR,
    message: str = "test error",
    ts: datetime | None = None,
) -> LogEntry:
    return LogEntry(
        line_number=line,
        raw=f"{level.value}: {message}",
        timestamp=ts,
        level=level,
        message=message,
    )


class TestErrorAnalyzer:
    def test_empty_entries(self):
        assert analyze_errors([]) == []

    def test_groups_similar_errors(self):
        entries = [
            _make_entry(1, message="Connection refused to 10.0.0.1"),
            _make_entry(2, message="Connection refused to 10.0.0.2"),
            _make_entry(3, message="Connection refused to 10.0.0.3"),
            _make_entry(4, message="Timeout waiting for response"),
        ]
        groups = analyze_errors(entries)
        assert len(groups) >= 1
        assert groups[0].count >= 3  # Three similar "Connection refused" errors

    def test_includes_warnings(self):
        entries = [
            _make_entry(1, LogLevel.WARNING, "Disk usage at 85%"),
            _make_entry(2, LogLevel.WARNING, "Disk usage at 90%"),
        ]
        groups = analyze_errors(entries, include_warnings=True)
        assert len(groups) >= 1

    def test_excludes_warnings(self):
        entries = [
            _make_entry(1, LogLevel.WARNING, "Disk usage at 85%"),
        ]
        groups = analyze_errors(entries, include_warnings=False)
        assert len(groups) == 0

    def test_normalize_message(self):
        assert "<IP>" in _normalize_message("Connection from 192.168.1.1 refused")
        assert "<UUID>" in _normalize_message("Request abc12345-1234-1234-1234-123456789abc failed")
        assert "<NUM>" in _normalize_message("Process 123456 crashed")

    def test_categorize_error(self):
        assert categorize_error("Connection refused to host") == "connection"
        assert categorize_error("Request timed out after 30s") == "timeout"
        assert categorize_error("Permission denied for /etc/shadow") == "permission"
        assert categorize_error("File not found: /missing.txt") == "not_found"
        assert categorize_error("Out of memory allocating buffer") == "out_of_memory"


class TestPatternAnalyzer:
    def test_empty(self):
        assert analyze_patterns([]) == []

    def test_detect_storm(self):
        base = datetime(2024, 1, 15, 10, 0, 0)
        entries = []
        # Normal period: 1 error per minute for 10 minutes
        for i in range(10):
            entries.append(_make_entry(i + 1, ts=base + timedelta(minutes=i)))
        # Storm: 50 errors in one minute
        for i in range(50):
            entries.append(_make_entry(100 + i, ts=base + timedelta(minutes=11, seconds=i)))
        patterns = analyze_patterns(entries)
        storm_patterns = [p for p in patterns if p.pattern_type == "storm"]
        assert len(storm_patterns) >= 1

    def test_detect_degradation(self):
        base = datetime(2024, 1, 15, 10, 0, 0)
        entries = []
        # First half (0-6 min): ~2 errors per minute = 12 errors
        for i in range(12):
            entries.append(_make_entry(i + 1, ts=base + timedelta(seconds=i * 30)))
        # Second half (6-12 min): ~10 errors per minute = 60 errors
        for i in range(60):
            entries.append(_make_entry(100 + i, ts=base + timedelta(minutes=6, seconds=i * 6)))

        patterns = analyze_patterns(entries)
        degrade = [p for p in patterns if p.pattern_type == "degradation"]
        assert len(degrade) >= 1


class TestAnomalyAnalyzer:
    def test_empty(self):
        assert analyze_anomalies([]) == []

    def test_detect_spike(self):
        base = datetime(2024, 1, 15, 10, 0, 0)
        entries = []
        # Normal hours: 5 errors each
        for h in range(10):
            for i in range(5):
                entries.append(_make_entry(
                    h * 5 + i,
                    ts=base + timedelta(hours=h, minutes=i * 10),
                ))
        # Spike hour: 50 errors
        for i in range(50):
            entries.append(_make_entry(
                200 + i,
                ts=base + timedelta(hours=10, minutes=i),
            ))

        anomalies = analyze_anomalies(entries)
        spikes = [a for a in anomalies if a.anomaly_type == "spike"]
        assert len(spikes) >= 1


class TestTimelineAnalyzer:
    def test_empty(self):
        assert analyze_timeline([]) == []

    def test_buckets_created(self):
        base = datetime(2024, 1, 15, 10, 0, 0)
        entries = [
            _make_entry(1, LogLevel.ERROR, ts=base),
            _make_entry(2, LogLevel.INFO, ts=base + timedelta(minutes=30)),
            _make_entry(3, LogLevel.ERROR, ts=base + timedelta(hours=1, minutes=15)),
            _make_entry(4, LogLevel.WARNING, ts=base + timedelta(hours=2)),
        ]
        timeline = analyze_timeline(entries, bucket_minutes=60)
        assert [b.total for b in timeline] == [2, 1, 1]

    def test_error_rate(self):
        base = datetime(2024, 1, 15, 10, 0, 0)
        entries = [
            _make_entry(1, LogLevel.ERROR, ts=base),
            _make_entry(2, LogLevel.ERROR, ts=base + timedelta(minutes=5)),
            _make_entry(3, LogLevel.INFO, ts=base + timedelta(minutes=10)),
            _make_entry(4, LogLevel.INFO, ts=base + timedelta(minutes=15)),
        ]
        timeline = analyze_timeline(entries, bucket_minutes=60)
        assert len(timeline) >= 1
        assert timeline[0].errors == 2
        assert timeline[0].total == 4
        assert timeline[0].error_rate == 0.5

    def test_refuses_a_range_with_far_too_many_buckets(self):
        entries = [_make_entry(1, ts=datetime(1900, 1, 15)), _make_entry(2, ts=datetime(2024, 1, 15))]
        with pytest.raises(ValueError, match="larger bucket_minutes"):
            analyze_timeline(entries, bucket_minutes=60)
        assert len(analyze_timeline(entries, bucket_minutes=1440)) == 45291

    def test_entries_land_in_the_bucket_that_contains_them(self):
        base = datetime(2024, 1, 15, 10, 0, 0)
        # Buckets are 10:00, 10:07, 10:14, 10:21; an edge belongs to the later bucket
        offsets = [
            timedelta(minutes=2),
            timedelta(minutes=6, seconds=59),
            timedelta(minutes=7),
            timedelta(minutes=21),
        ]
        entries = [_make_entry(i, ts=base + off) for i, off in enumerate(offsets)]
        timeline = analyze_timeline(entries, bucket_minutes=7)
        assert [b.total for b in timeline] == [2, 1, 0, 1]
        assert timeline[1].start == base + timedelta(minutes=7)

    def test_find_peak_hours(self):
        base = datetime(2024, 1, 15, 10, 0, 0)
        entries = []
        for i in range(5):
            entries.append(_make_entry(i, LogLevel.INFO, ts=base + timedelta(minutes=i)))
        for i in range(20):
            entries.append(_make_entry(100 + i, LogLevel.INFO, ts=base + timedelta(hours=1, minutes=i)))

        timeline = analyze_timeline(entries, bucket_minutes=60)
        peaks = find_peak_hours(timeline, top_n=1)
        assert len(peaks) >= 1
        assert peaks[0]["total"] == 20