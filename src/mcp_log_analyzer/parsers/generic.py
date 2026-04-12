"""Generic/fallback log parser for unknown formats."""

from __future__ import annotations

import re
from typing import Optional

from ..models import LogEntry, LogFormat
from ..utils import detect_log_level, parse_timestamp
from .base import BaseParser

# Pattern for stack traces (Java, Python, Go, etc.)
STACK_TRACE_RE = re.compile(
    r"(?:^\s+at\s+|^Traceback|^\s+File\s+\"|^goroutine\s+\d+|^\s+\.\.\.)", re.MULTILINE
)


class GenericParser(BaseParser):
    """Fallback parser that tries to extract timestamps and levels from any log format."""

    format_name = LogFormat.GENERIC

    def detect(self, lines: list[str]) -> bool:
        # Generic parser is always the fallback
        return True

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        if not raw_line.strip():
            return None

        timestamp = parse_timestamp(raw_line)
        level = detect_log_level(raw_line)

        # Try to extract a clean message by removing timestamp and level prefix
        message = raw_line
        # Remove common prefixes like "2024-01-15 10:30:00 ERROR: "
        cleaned = re.sub(
            r"^\d{4}[-/]\d{2}[-/]\d{2}[\sT]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Z+-][\d:]*)?[\s-]*",
            "",
            message,
        )
        cleaned = re.sub(
            r"^(?:EMERGENCY|EMERG|ALERT|CRITICAL|CRIT|FATAL|ERROR|ERR|WARNING|WARN|NOTICE|INFO|DEBUG|TRACE|VERBOSE)[:\s-]*",
            "",
            cleaned,
            flags=re.IGNORECASE,
        )
        if cleaned.strip():
            message = cleaned.strip()

        is_stack = bool(STACK_TRACE_RE.search(raw_line))

        return LogEntry(
            line_number=line_number,
            raw=raw_line,
            timestamp=timestamp,
            level=level,
            message=message,
            extras={"is_stack_trace": True} if is_stack else {},
        )