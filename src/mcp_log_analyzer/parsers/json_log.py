"""JSON structured log parser."""

from __future__ import annotations

import json
from typing import Optional

from ..models import LogEntry, LogFormat, LogLevel
from ..utils import detect_log_level, parse_timestamp
from .base import BaseParser

# Common field names for timestamp
TIMESTAMP_FIELDS = ["timestamp", "time", "ts", "@timestamp", "datetime", "date", "created", "logged_at"]

# Common field names for log level
LEVEL_FIELDS = ["level", "severity", "log_level", "loglevel", "lvl", "priority"]

# Numbers that pino and bunyan write in "level"
NUMERIC_LEVELS = {
    10: LogLevel.TRACE,
    20: LogLevel.DEBUG,
    30: LogLevel.INFO,
    40: LogLevel.WARNING,
    50: LogLevel.ERROR,
    60: LogLevel.CRITICAL,
}

# Common field names for message
MESSAGE_FIELDS = ["message", "msg", "text", "log", "description", "body"]

# Common field names for source/logger
SOURCE_FIELDS = ["source", "logger", "logger_name", "name", "component", "module", "service"]


def _find_field(obj: dict, candidates: list[str]) -> Optional[str]:
    """Find the first matching field name (case-insensitive)."""
    lower_keys = {k.lower(): k for k in obj}
    for candidate in candidates:
        real_key = lower_keys.get(candidate.lower())
        if real_key is not None:
            return real_key
    return None

class JSONLogParser(BaseParser):
    """Parser for JSON-lines (one JSON object per line) log format."""

    format_name = LogFormat.JSON

    def detect(self, lines: list[str]) -> bool:
        json_count = 0
        for line in lines[:10]:
            stripped = line.strip()
            if stripped.startswith("{"):
                try:
                    json.loads(stripped)
                    json_count += 1
                except (ValueError, RecursionError):
                    pass
        return json_count >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        stripped = raw_line.strip()
        if not stripped.startswith("{"):
            return None

        try:
            obj = json.loads(stripped)
        except (ValueError, RecursionError):
            return None

        if not isinstance(obj, dict):
            return None

        # Extract timestamp
        ts_key = _find_field(obj, TIMESTAMP_FIELDS)
        timestamp = parse_timestamp(str(obj[ts_key])) if ts_key else None

        # Extract level
        lvl_key = _find_field(obj, LEVEL_FIELDS)
        if lvl_key and lvl_key.lower() == "level" and isinstance(obj[lvl_key], int):
            level = NUMERIC_LEVELS.get(obj[lvl_key], LogLevel.UNKNOWN)
        elif lvl_key:
            level = detect_log_level(str(obj[lvl_key]))
        else:
            level = LogLevel.UNKNOWN

        # Extract message
        msg_key = _find_field(obj, MESSAGE_FIELDS)
        message = str(obj[msg_key]) if msg_key else json.dumps(obj)

        # Extract source
        src_key = _find_field(obj, SOURCE_FIELDS)
        source = str(obj[src_key]) if src_key else None

        # Collect remaining fields as extras
        used_keys = {ts_key, lvl_key, msg_key, src_key} - {None}
        extras = {k: v for k, v in obj.items() if k not in used_keys}

        # Check for stack trace
        for st_field in ["stack_trace", "stacktrace", "stack", "traceback", "exception"]:
            if st_field in obj:
                extras["stack_trace"] = obj[st_field]
                break

        return LogEntry(
            line_number=line_number,
            raw=raw_line,
            timestamp=timestamp,
            level=level,
            message=message,
            source=source,
            extras=extras,
        )