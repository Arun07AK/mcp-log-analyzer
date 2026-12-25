"""Utility functions for MCP Log Analyzer."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Generator, Optional

from .models import LogFormat, LogLevel

# Maximum lines to read in one pass for large files
MAX_LINES_DEFAULT = 50_000

# Common timestamp patterns and their strptime formats
TIMESTAMP_PATTERNS: list[tuple[re.Pattern, str]] = [
    # ISO 8601: 2024-01-15T10:30:00.123Z or 2024-01-15T10:30:00+00:00
    (re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})"), "%Y-%m-%dT%H:%M:%S"),
    # ISO 8601 without timezone: 2024-01-15T10:30:00
    (re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"), "%Y-%m-%dT%H:%M:%S"),
    # Nginx/Apache: 15/Jan/2024:10:30:00 +0000
    (re.compile(r"\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}\s[+-]\d{4}"), "%d/%b/%Y:%H:%M:%S %z"),
    # Syslog: Jan 15 10:30:00
    (re.compile(r"[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}"), "%b %d %H:%M:%S"),
    # Common date format: 2024-01-15 10:30:00
    (re.compile(r"\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2}"), "%Y-%m-%d %H:%M:%S"),
    # Unix epoch (seconds): 1705312200
    (re.compile(r"^\d{10}$"), "epoch_s"),
    # Unix epoch (milliseconds): 1705312200000
    (re.compile(r"^\d{13}$"), "epoch_ms"),
]

# The year given to log lines that have none. A leap year, so that Feb 29 is a date.
NO_YEAR = 1904

_MONTHS = {
    name: number
    for number, name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1)
}

# Log level keywords mapped to LogLevel enum
LEVEL_KEYWORDS: dict[str, LogLevel] = {
    "emerg": LogLevel.EMERGENCY,
    "emergency": LogLevel.EMERGENCY,
    "alert": LogLevel.ALERT,
    "crit": LogLevel.CRITICAL,
    "critical": LogLevel.CRITICAL,
    "fatal": LogLevel.CRITICAL,
    "err": LogLevel.ERROR,
    "error": LogLevel.ERROR,
    "warn": LogLevel.WARNING,
    "warning": LogLevel.WARNING,
    "notice": LogLevel.NOTICE,
    "info": LogLevel.INFO,
    "informational": LogLevel.INFO,
    "debug": LogLevel.DEBUG,
    "trace": LogLevel.TRACE,
    "verbose": LogLevel.TRACE,
}

# Pattern to find log level in a line
LEVEL_PATTERN = re.compile(
    r"\b(EMERGENCY|EMERG|ALERT|CRITICAL|CRIT|FATAL|ERROR|ERR|WARNING|WARN|NOTICE|INFO|DEBUG|TRACE|VERBOSE)\b",
    re.IGNORECASE,
)


def read_file_lines(
    file_path: str,
    max_lines: int = MAX_LINES_DEFAULT,
    offset: int = 0,
) -> Generator[tuple[int, str], None, None]:
    """Stream lines from a file with line numbers.
    
    Handles large files efficiently by yielding one line at a time.
    
    Args:
        file_path: Path to the log file.
        max_lines: Maximum number of lines to read.
        offset: Number of lines to skip from the beginning.
    
    Yields:
        Tuples of (line_number, line_content).
    """
    path = Path(file_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    count = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line_no, line in enumerate(fh, start=1):
            if line_no <= offset:
                continue
            yield line_no, line.rstrip("\n\r")
            count += 1
            if count >= max_lines:
                break


def count_file_lines(file_path: str) -> int:
    """Count total lines in a file efficiently."""
    path = Path(file_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {file_path}")
    count = 0
    with open(path, "rb") as fh:
        for _ in fh:
            count += 1
    return count


def _build_datetime(raw: str, fmt: str) -> Optional[datetime]:
    """Build the datetime strptime would return (but for NO_YEAR), at a fraction of its cost.

    The matching regex has already fixed where each field sits in raw. Returns
    None when a field is out of range, so the caller can fall back to strptime.
    """
    if not raw.isascii():  # \d also matches other scripts' digits; strptime decides
        return None
    try:
        if fmt.startswith("%Y"):  # YYYY-MM-DD?HH:MM:SS; any UTC offset is ignored
            return datetime(
                int(raw[0:4]), int(raw[5:7]), int(raw[8:10]),
                int(raw[11:13]), int(raw[14:16]), int(raw[17:19]),
            )
        if fmt.startswith("%d"):  # DD/Mon/YYYY:HH:MM:SS +HHMM
            minutes = int(raw[24:26])
            if minutes > 59:
                return None
            offset = timedelta(hours=int(raw[22:24]), minutes=minutes)
            return datetime(
                int(raw[7:11]), _MONTHS[raw[3:6]], int(raw[0:2]),
                int(raw[12:14]), int(raw[15:17]), int(raw[18:20]),
                tzinfo=timezone(-offset if raw[21] == "-" else offset),
            )
        # Mon DD HH:MM:SS
        month, day, clock = raw.split()
        return datetime(
            NO_YEAR, _MONTHS[month], int(day),
            int(clock[0:2]), int(clock[3:5]), int(clock[6:8]),
        )
    except (ValueError, KeyError):
        return None


def parse_timestamp(text: str) -> Optional[datetime]:
    """Attempt to parse a timestamp from text using known patterns.
    
    Tries multiple formats and returns the first successful parse.
    Returns None if no pattern matches.
    """
    text = text.strip()
    for pattern, fmt in TIMESTAMP_PATTERNS:
        match = pattern.search(text)
        if match:
            raw = match.group(0)
            try:
                if fmt == "epoch_s":
                    return datetime.fromtimestamp(int(raw))
                elif fmt == "epoch_ms":
                    return datetime.fromtimestamp(int(raw) / 1000)
                else:
                    fast = _build_datetime(raw, fmt)
                    if fast is not None:
                        return fast
                    # Strip fractional seconds and timezone for basic parsing
                    clean = re.sub(r"\.\d+", "", raw)
                    clean = re.sub(r"Z$", "+0000", clean)
                    try:
                        return datetime.strptime(clean, fmt)
                    except ValueError:
                        # Try without timezone
                        base_fmt = fmt.replace(" %z", "").replace("%z", "")
                        clean_no_tz = re.sub(r"[+-]\d{2}:?\d{2}$", "", clean).strip()
                        return datetime.strptime(clean_no_tz, base_fmt)
            except (ValueError, OSError):
                continue
    return None


def detect_log_level(text: str) -> LogLevel:
    """Detect log level from a text string."""
    match = LEVEL_PATTERN.search(text)
    if match:
        keyword = match.group(1).lower()
        return LEVEL_KEYWORDS.get(keyword, LogLevel.UNKNOWN)
    return LogLevel.UNKNOWN


def detect_format(lines: list[str]) -> LogFormat:
    """Auto-detect log format by examining sample lines.
    
    Checks the first several lines against known format patterns
    and returns the best match.
    """
    if not lines:
        return LogFormat.UNKNOWN

    sample = lines[:20]

    # Check for JSON format first
    json_count = sum(1 for line in sample if line.strip().startswith("{"))
    if json_count > len(sample) * 0.7:
        # Check if it's Docker JSON format
        import json as json_mod
        for line in sample:
            try:
                obj = json_mod.loads(line)
                if "log" in obj and "stream" in obj:
                    return LogFormat.DOCKER_JSON
            except (json_mod.JSONDecodeError, TypeError):
                pass
        return LogFormat.JSON

    # Nginx access log pattern: IP - - [timestamp] "METHOD path HTTP/x.x" status size
    nginx_access = re.compile(
        r'^\d+\.\d+\.\d+\.\d+\s.*\[.+\]\s"[A-Z]+\s.+\sHTTP/[\d.]+"'
    )
    # Apache uses the same combined log format
    nginx_count = sum(1 for line in sample if nginx_access.match(line))
    if nginx_count > len(sample) * 0.5:
        return LogFormat.NGINX_ACCESS

    # Nginx error log: YYYY/MM/DD HH:MM:SS [level] PID#TID:
    nginx_error = re.compile(r"^\d{4}/\d{2}/\d{2}\s\d{2}:\d{2}:\d{2}\s\[")
    if sum(1 for line in sample if nginx_error.match(line)) > len(sample) * 0.5:
        return LogFormat.NGINX_ERROR

    # Syslog RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME ...
    rfc5424 = re.compile(r"^<\d+>\d+\s")
    if sum(1 for line in sample if rfc5424.match(line)) > len(sample) * 0.5:
        return LogFormat.SYSLOG_RFC5424

    # Syslog RFC 3164: Mon DD HH:MM:SS hostname
    rfc3164 = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}\s\S+")
    if sum(1 for line in sample if rfc3164.match(line)) > len(sample) * 0.5:
        return LogFormat.SYSLOG_RFC3164

    # Docker compose: container_name | message
    docker_compose = re.compile(r"^\S+\s+\|\s+")
    if sum(1 for line in sample if docker_compose.match(line)) > len(sample) * 0.5:
        return LogFormat.DOCKER_COMPOSE

    # Apache error log: [DAY Mon DD HH:MM:SS.usec YYYY] [module:level]
    apache_error = re.compile(r"^\[[A-Z][a-z]{2}\s[A-Z][a-z]{2}\s\d{2}\s")
    if sum(1 for line in sample if apache_error.match(line)) > len(sample) * 0.5:
        return LogFormat.APACHE_ERROR

    return LogFormat.GENERIC


def format_duration(seconds: float) -> str:
    """Format seconds into human-readable duration."""
    if seconds < 60:
        return f"{seconds:.1f}s"
    elif seconds < 3600:
        return f"{seconds / 60:.1f}m"
    elif seconds < 86400:
        return f"{seconds / 3600:.1f}h"
    return f"{seconds / 86400:.1f}d"


def format_count(n: int) -> str:
    """Format large numbers with K/M suffixes."""
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    elif n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return str(n)


def truncate(text: str, max_len: int = 120) -> str:
    """Truncate text with ellipsis."""
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def is_error_level(level: LogLevel) -> bool:
    """Check if a log level represents an error or worse."""
    return level in (
        LogLevel.EMERGENCY,
        LogLevel.ALERT,
        LogLevel.CRITICAL,
        LogLevel.ERROR,
    )


def is_warning_level(level: LogLevel) -> bool:
    """Check if a log level is a warning."""
    return level == LogLevel.WARNING
