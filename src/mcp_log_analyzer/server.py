"""MCP Log Analyzer — main server with all tools."""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path
from typing import Optional

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field, ConfigDict

from .models import (
    AccessLogEntry,
    AnalysisResult,
    ComparisonResult,
    LogEntry,
    LogFormat,
    LogLevel,
    SearchResult,
    StatsResult,
)
from .utils import (
    NO_YEAR,
    count_file_lines,
    detect_log_level,
    format_count,
    read_file_lines,
    truncate,
)
from .parsers.base import BaseParser
from .parsers.nginx import NginxAccessParser, NginxErrorParser
from .parsers.syslog import SyslogRFC3164Parser, SyslogRFC5424Parser
from .parsers.json_log import JSONLogParser
from .parsers.docker import DockerJSONParser, DockerComposeParser
from .parsers.apache import ApacheAccessParser, ApacheErrorParser
from .parsers.kubernetes import KubernetesParser
from .parsers.cloudwatch import CloudWatchParser
from .parsers.windows_event import WindowsEventParser
from .parsers.generic import GenericParser
from .cache import get_cache
from .analyzers.error_analyzer import analyze_errors, categorize_error
from .analyzers.pattern_analyzer import analyze_patterns
from .analyzers.anomaly_analyzer import analyze_anomalies
from .analyzers.timeline_analyzer import analyze_timeline, find_peak_hours, find_error_spikes

# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------
mcp = FastMCP("mcp_log_analyzer")

# Registry of parsers in priority order
PARSERS: list[BaseParser] = [
    NginxAccessParser(),
    NginxErrorParser(),
    ApacheAccessParser(),
    ApacheErrorParser(),
    SyslogRFC5424Parser(),
    SyslogRFC3164Parser(),
    DockerJSONParser(),
    DockerComposeParser(),
    KubernetesParser(),
    CloudWatchParser(),
    WindowsEventParser(),
    JSONLogParser(),
    GenericParser(),  # fallback — always matches
]

def _pick_parser(sample_lines: list[str]) -> BaseParser:
    """Pick the best parser for the given sample lines."""
    if not sample_lines:  # an empty file would match every format
        return PARSERS[-1]
    for parser in PARSERS:
        if parser.detect(sample_lines):
            return parser
    return PARSERS[-1]  # GenericParser


def _parser_for(file_path: str) -> BaseParser:
    """Pick the parser from the first lines of a file."""
    return _pick_parser([line for _, line in read_file_lines(file_path, max_lines=50)])


def _make_times_comparable(entries: list[LogEntry]) -> None:
    """Even out times that only some entries give in full.

    UTC offsets are dropped, as Python cannot compare times with and without one. A
    missing year becomes the one closest to the last dated entry (or to the first).
    """
    has_offset = {e.timestamp.tzinfo is not None for e in entries if e.timestamp}
    if len(has_offset) == 2:
        for e in entries:
            if e.timestamp:
                e.timestamp = e.timestamp.replace(tzinfo=None)

    dated = next((e.timestamp for e in entries if e.timestamp and e.timestamp.year != NO_YEAR), None)
    if dated is None:
        return
    for e in entries:
        ts = e.timestamp
        if ts is None:
            continue
        if ts.year != NO_YEAR:
            dated = ts
            continue
        year = NO_YEAR + round((dated - ts) / timedelta(days=365.2425))
        try:
            e.timestamp = ts.replace(year=year)
        except ValueError:  # Feb 29 of another year
            e.timestamp = None


def _parse_file(file_path: str, max_lines: int = 50_000) -> tuple[BaseParser, list[LogEntry]]:
    """Parse a log file: detect format and return entries.

    Results are cached by (file_path, mtime, size, max_lines) so
    repeated queries on an unchanged file skip re-parsing.
    """
    cache = get_cache()
    cached = cache.get(file_path, max_lines)
    if cached is not None:
        return cached

    key = cache.make_key(file_path, max_lines)  # before reading, as the file may grow meanwhile
    parser = _parser_for(file_path)

    entries: list[LogEntry] = []
    for line_no, line in read_file_lines(file_path, max_lines=max_lines):
        entry = parser.parse_line(line_no, line)
        if entry is not None:
            entries.append(entry)
    _make_times_comparable(entries)

    cache.put(file_path, max_lines, parser, entries, key)
    return parser, entries


def _level_filter(level: Optional[str]) -> Optional[LogLevel]:
    """Turn a level typed by the caller into a LogLevel. None means no filter."""
    if not level:
        return None
    target = detect_log_level(level)
    if target == LogLevel.UNKNOWN and level.lower() != "unknown":
        names = ", ".join(lv.value for lv in LogLevel)
        raise ValueError(f"Unknown level '{level}'. Use one of: {names}")
    return target


def _level_counts(entries: list[LogEntry]) -> dict[str, int]:
    """Count entries per log level."""
    counts: dict[str, int] = {}
    for e in entries:
        key = e.level.value
        counts[key] = counts.get(key, 0) + 1
    return counts

def _generate_summary(
    file_path: str,
    fmt: LogFormat,
    total_lines: int,
    entries: list[LogEntry],
    errors: list,
    anomalies: list,
    patterns: list,
) -> str:
    """Generate a plain-English summary of the analysis."""
    parts: list[str] = []
    parts.append(f"Analyzed {format_count(total_lines)} lines from {Path(file_path).name} (format: {fmt.value}).")

    lc = _level_counts(entries)
    err_count = sum(v for k, v in lc.items() if k in ("error", "critical", "emergency", "alert"))
    warn_count = lc.get("warning", 0)

    if err_count == 0 and warn_count == 0:
        parts.append("No errors or warnings found — the log looks healthy.")
    else:
        parts.append(f"Found {err_count} errors and {warn_count} warnings.")

    if errors:
        parts.append(f"Top issue: \"{truncate(errors[0].pattern, 80)}\" ({errors[0].count} occurrences).")

    if anomalies:
        high = [a for a in anomalies if a.severity in ("high", "critical")]
        if high:
            parts.append(f"{len(high)} high-severity anomalies detected.")

    if patterns:
        types = {p.pattern_type for p in patterns}
        if "storm" in types:
            parts.append("Error storms detected — check for cascading failures.")
        if "degradation" in types:
            parts.append("Error rate is increasing over time — possible degradation.")
        if "periodic" in types:
            parts.append("Periodic errors found — may be related to cron jobs or scheduled tasks.")

    return " ".join(parts)

# ---------------------------------------------------------------------------
# Input models
# ---------------------------------------------------------------------------

class LogAnalyzeInput(BaseModel):
    """Input for the log_analyze tool."""
    model_config = ConfigDict(str_strip_whitespace=True)
    file_path: str = Field(..., description="Absolute path to the log file to analyze")
    max_lines: int = Field(default=50_000, description="Maximum lines to read", ge=1, le=500_000)


class LogSearchInput(BaseModel):
    """Input for the log_search tool."""
    model_config = ConfigDict(str_strip_whitespace=True)
    file_path: str = Field(..., description="Absolute path to the log file")
    pattern: str = Field(..., description="Search pattern (regex supported)", min_length=1)
    max_results: int = Field(default=100, description="Maximum results to return", ge=1, le=1000)
    level: Optional[str] = Field(default=None, description="Filter by log level (e.g., 'error', 'warning')")


class LogParseInput(BaseModel):
    """Input for the log_parse tool."""
    model_config = ConfigDict(str_strip_whitespace=True)
    file_path: str = Field(..., description="Absolute path to the log file")
    max_lines: int = Field(default=1000, description="Maximum lines to parse", ge=1, le=50_000)
    offset: int = Field(default=0, description="Lines to skip from the beginning", ge=0)


class LogErrorsInput(BaseModel):
    """Input for the log_errors tool."""
    model_config = ConfigDict(str_strip_whitespace=True)
    file_path: str = Field(..., description="Absolute path to the log file")
    top_n: int = Field(default=20, description="Number of top error groups to return", ge=1, le=100)
    include_warnings: bool = Field(default=True, description="Include warnings in addition to errors")
    max_lines: int = Field(default=50_000, description="Maximum lines to read", ge=1, le=500_000)

class LogTimelineInput(BaseModel):
    """Input for the log_timeline tool."""
    model_config = ConfigDict(str_strip_whitespace=True)
    file_path: str = Field(..., description="Absolute path to the log file")
    bucket_minutes: int = Field(default=60, description="Time bucket size in minutes", ge=1, le=1440)
    max_lines: int = Field(default=50_000, description="Maximum lines to read", ge=1, le=500_000)


class LogCompareInput(BaseModel):
    """Input for the log_compare tool."""
    model_config = ConfigDict(str_strip_whitespace=True)
    file_path_a: str = Field(..., description="Path to first log file (baseline)")
    file_path_b: str = Field(..., description="Path to second log file (comparison)")
    max_lines: int = Field(default=50_000, description="Maximum lines per file", ge=1, le=500_000)


class LogTailInput(BaseModel):
    """Input for the log_tail tool."""
    model_config = ConfigDict(str_strip_whitespace=True)
    file_path: str = Field(..., description="Absolute path to the log file")
    n: int = Field(default=50, description="Number of last lines to show", ge=1, le=1000)
    level: Optional[str] = Field(default=None, description="Filter by log level")


class LogStatsInput(BaseModel):
    """Input for the log_stats tool."""
    model_config = ConfigDict(str_strip_whitespace=True)
    file_path: str = Field(..., description="Absolute path to the log file")
    max_lines: int = Field(default=50_000, description="Maximum lines to read", ge=1, le=500_000)

# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

@mcp.tool(
    name="log_analyze",
    annotations={
        "title": "Analyze Log File",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def log_analyze(params: LogAnalyzeInput) -> str:
    """Run a full analysis on a log file.

    Auto-detects the log format, parses entries, categorizes errors,
    detects patterns and anomalies, builds a timeline, and returns
    a comprehensive summary with actionable insights.

    Returns JSON with: format_detected, total_lines, level_counts,
    top_errors, timeline, anomalies, patterns, and a plain-English summary.
    """
    try:
        total_lines = count_file_lines(params.file_path)
        parser, entries = _parse_file(params.file_path, params.max_lines)

        errors = analyze_errors(entries)
        timeline = analyze_timeline(entries)
        anomalies = analyze_anomalies(entries)
        patterns = analyze_patterns(entries)

        timestamps = [e.timestamp for e in entries if e.timestamp]
        summary = _generate_summary(
            params.file_path, parser.format_name, total_lines,
            entries, errors, anomalies, patterns,
        )

        result = AnalysisResult(
            file_path=params.file_path,
            format_detected=parser.format_name,
            total_lines=total_lines,
            parsed_lines=len(entries),
            date_range_start=min(timestamps) if timestamps else None,
            date_range_end=max(timestamps) if timestamps else None,
            level_counts=_level_counts(entries),
            top_errors=errors[:10],
            timeline=timeline,
            anomalies=anomalies,
            patterns=patterns,
            summary=summary,
        )
        return result.model_dump_json(indent=2)
    except FileNotFoundError:
        return json.dumps({"error": f"File not found: {params.file_path}"})
    except Exception as e:
        return json.dumps({"error": f"Analysis failed: {type(e).__name__}: {e}"})

@mcp.tool(
    name="log_search",
    annotations={
        "title": "Search Log File",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def log_search(params: LogSearchInput) -> str:
    """Search a log file for lines matching a pattern (regex supported).

    Optionally filter by log level. Returns matching log entries
    with line numbers, timestamps, and parsed fields.
    """
    import re

    try:
        regex = re.compile(params.pattern, re.IGNORECASE)
    except re.error as e:
        return json.dumps({"error": f"Invalid regex: {e}"})
    try:
        level = _level_filter(params.level)
    except ValueError as e:
        return json.dumps({"error": str(e)})

    matches: list[LogEntry] = []
    total_matches = 0
    try:
        parser = _parser_for(params.file_path)
        # Only matching lines are parsed, and few are kept, so the whole file can be searched
        for line_no, line in read_file_lines(params.file_path, max_lines=sys.maxsize):
            if not regex.search(line):
                continue
            entry = parser.parse_line(line_no, line)
            if entry is None or (level and entry.level != level):
                continue
            total_matches += 1
            if len(matches) < params.max_results:
                matches.append(entry)
    except FileNotFoundError:
        return json.dumps({"error": f"File not found: {params.file_path}"})

    result = SearchResult(
        query=params.pattern,
        total_matches=total_matches,
        matches=matches,
    )
    return result.model_dump_json(indent=2)

@mcp.tool(
    name="log_parse",
    annotations={
        "title": "Parse Log File",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def log_parse(params: LogParseInput) -> str:
    """Parse a log file and return structured data.

    Auto-detects the format and returns parsed entries with
    timestamp, level, message, and source fields.
    """
    try:
        parser = _parser_for(params.file_path)
        entries: list[LogEntry] = []
        failed_lines = 0
        for line_no, line in read_file_lines(params.file_path, max_lines=params.max_lines, offset=params.offset):
            entry = parser.parse_line(line_no, line)
            if entry is not None:
                entries.append(entry)
            elif line.strip():
                failed_lines += 1
        _make_times_comparable(entries)

        from .models import ParseResult
        timestamps = [e.timestamp for e in entries if e.timestamp]
        result = ParseResult(
            format_detected=parser.format_name,
            total_lines=count_file_lines(params.file_path),
            parsed_lines=len(entries),
            failed_lines=failed_lines,
            entries=entries[:params.max_lines],
            date_range_start=min(timestamps) if timestamps else None,
            date_range_end=max(timestamps) if timestamps else None,
        )
        return result.model_dump_json(indent=2)
    except FileNotFoundError:
        return json.dumps({"error": f"File not found: {params.file_path}"})
    except Exception as e:
        return json.dumps({"error": f"Parse failed: {type(e).__name__}: {e}"})

@mcp.tool(
    name="log_errors",
    annotations={
        "title": "Extract Log Errors",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def log_errors(params: LogErrorsInput) -> str:
    """Extract and group errors/warnings from a log file.

    Returns errors grouped by type and frequency, with first/last
    occurrence timestamps, sample messages, and error categories.
    """
    try:
        parser, entries = _parse_file(params.file_path, params.max_lines)
        groups = analyze_errors(entries, top_n=params.top_n, include_warnings=params.include_warnings)

        output = {
            "file": params.file_path,
            "format": parser.format_name.value,
            "total_entries": len(entries),
            "error_groups": [
                {
                    **g.model_dump(),
                    "category": categorize_error(g.pattern),
                    "first_seen": g.first_seen.isoformat() if g.first_seen else None,
                    "last_seen": g.last_seen.isoformat() if g.last_seen else None,
                }
                for g in groups
            ],
        }
        return json.dumps(output, indent=2, default=str)
    except FileNotFoundError:
        return json.dumps({"error": f"File not found: {params.file_path}"})
    except Exception as e:
        return json.dumps({"error": f"Error extraction failed: {type(e).__name__}: {e}"})

@mcp.tool(
    name="log_timeline",
    annotations={
        "title": "Log Error Timeline",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def log_timeline(params: LogTimelineInput) -> str:
    """Show error rate over time with spike detection.

    Buckets log entries into time windows and reports total entries,
    errors, warnings, error rate, and detected spikes per bucket.
    """
    try:
        parser, entries = _parse_file(params.file_path, params.max_lines)
        timeline = analyze_timeline(entries, bucket_minutes=params.bucket_minutes)
        peaks = find_peak_hours(timeline)
        spikes = find_error_spikes(timeline)

        output = {
            "file": params.file_path,
            "bucket_minutes": params.bucket_minutes,
            "buckets": [b.model_dump() for b in timeline],
            "peak_hours": peaks,
            "error_spikes": spikes,
        }
        return json.dumps(output, indent=2, default=str)
    except FileNotFoundError:
        return json.dumps({"error": f"File not found: {params.file_path}"})
    except Exception as e:
        return json.dumps({"error": f"Timeline failed: {type(e).__name__}: {e}"})

@mcp.tool(
    name="log_compare",
    annotations={
        "title": "Compare Log Files",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def log_compare(params: LogCompareInput) -> str:
    """Compare two log files. Show new errors, resolved errors, and frequency changes.

    Useful for comparing before/after a deploy, or two different time periods.
    """
    try:
        _, entries_a = _parse_file(params.file_path_a, params.max_lines)
        _, entries_b = _parse_file(params.file_path_b, params.max_lines)

        errors_a = analyze_errors(entries_a, top_n=100)
        errors_b = analyze_errors(entries_b, top_n=100)

        patterns_a = {g.pattern for g in errors_a}
        patterns_b = {g.pattern for g in errors_b}

        new_errors = [g for g in errors_b if g.pattern not in patterns_a]
        resolved = [g for g in errors_a if g.pattern not in patterns_b]

        freq_changes = []
        map_a = {g.pattern: g.count for g in errors_a}
        map_b = {g.pattern: g.count for g in errors_b}
        for pattern, ca in map_a.items():
            cb = map_b.get(pattern, ca)
            if ca != cb:
                change_pct = ((cb - ca) / ca * 100) if ca else 0
                freq_changes.append({
                    "pattern": pattern,
                    "count_a": ca,
                    "count_b": cb,
                    "change_percent": round(change_pct, 1),
                })
        freq_changes.sort(key=lambda x: abs(x["change_percent"]), reverse=True)
        summary_parts = []
        if new_errors:
            summary_parts.append(f"{len(new_errors)} new error types appeared.")
        if resolved:
            summary_parts.append(f"{len(resolved)} error types resolved.")
        if freq_changes:
            increased = sum(1 for f in freq_changes if f["change_percent"] > 0)
            decreased = sum(1 for f in freq_changes if f["change_percent"] < 0)
            summary_parts.append(f"{increased} errors increased, {decreased} decreased in frequency.")
        if not summary_parts:
            summary_parts.append("No significant differences found.")

        result = ComparisonResult(
            new_errors=new_errors[:20],
            resolved_errors=resolved[:20],
            frequency_changes=freq_changes[:20],
            summary=" ".join(summary_parts),
        )
        return result.model_dump_json(indent=2)
    except FileNotFoundError as e:
        return json.dumps({"error": str(e)})
    except Exception as e:
        return json.dumps({"error": f"Comparison failed: {type(e).__name__}: {e}"})

@mcp.tool(
    name="log_tail",
    annotations={
        "title": "Tail Log File",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def log_tail(params: LogTailInput) -> str:
    """Show the last N lines of a log file with optional level filtering.

    Like 'tail -n' but with parsed structure and optional filtering.
    """
    try:
        level = _level_filter(params.level)
    except ValueError as e:
        return json.dumps({"error": str(e)})

    try:
        total = count_file_lines(params.file_path)
        offset = max(0, total - params.n * 2)  # read extra to account for filtering

        parser = _parser_for(params.file_path)

        entries: list[LogEntry] = []
        for line_no, line in read_file_lines(params.file_path, max_lines=params.n * 2, offset=offset):
            entry = parser.parse_line(line_no, line)
            if entry is not None:
                if level and entry.level != level:
                    continue
                entries.append(entry)

        tail_entries = entries[-params.n:]
        output = {
            "file": params.file_path,
            "total_lines": total,
            "showing": len(tail_entries),
            "lines": [
                {
                    "line_number": e.line_number,
                    "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                    "level": e.level.value,
                    "message": e.message,
                }
                for e in tail_entries
            ],
        }
        return json.dumps(output, indent=2)
    except FileNotFoundError:
        return json.dumps({"error": f"File not found: {params.file_path}"})
    except Exception as e:
        return json.dumps({"error": f"Tail failed: {type(e).__name__}: {e}"})

@mcp.tool(
    name="log_stats",
    annotations={
        "title": "Log File Statistics",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def log_stats(params: LogStatsInput) -> str:
    """Quick statistics for a log file.

    Returns: total lines, date range, level breakdown, top IPs,
    top endpoints, top status codes, and response time percentiles
    (for access logs).
    """
    try:
        total_lines = count_file_lines(params.file_path)
        parser, entries = _parse_file(params.file_path, params.max_lines)

        timestamps = [e.timestamp for e in entries if e.timestamp]

        # Access log specific stats
        from collections import Counter
        ip_counter: Counter = Counter()
        path_counter: Counter = Counter()
        status_counter: Counter = Counter()
        response_times: list[float] = []

        for e in entries:
            if isinstance(e, AccessLogEntry):
                if e.ip_address:
                    ip_counter[e.ip_address] += 1
                if e.path:
                    path_counter[e.path] += 1
                if e.status_code:
                    status_counter[str(e.status_code)] += 1
                if e.response_time is not None:
                    response_times.append(e.response_time)

        def _top(counter: Counter, n: int = 10) -> list[dict]:
            return [{"value": k, "count": v} for k, v in counter.most_common(n)]

        def _percentile(data: list[float], p: float) -> Optional[float]:
            if not data:
                return None
            s = sorted(data)
            idx = int(len(s) * p / 100)
            return round(s[min(idx, len(s) - 1)], 4)
        result = StatsResult(
            file_path=params.file_path,
            total_lines=total_lines,
            format_detected=parser.format_name,
            date_range_start=min(timestamps) if timestamps else None,
            date_range_end=max(timestamps) if timestamps else None,
            level_counts=_level_counts(entries),
            top_ips=_top(ip_counter),
            top_paths=_top(path_counter),
            top_status_codes=_top(status_counter),
            response_time_p50=_percentile(response_times, 50),
            response_time_p95=_percentile(response_times, 95),
            response_time_p99=_percentile(response_times, 99),
        )
        return result.model_dump_json(indent=2)
    except FileNotFoundError:
        return json.dumps({"error": f"File not found: {params.file_path}"})
    except Exception as e:
        return json.dumps({"error": f"Stats failed: {type(e).__name__}: {e}"})

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    """Run the MCP server."""
    mcp.run()


if __name__ == "__main__":
    main()
