"""Windows Event Log parser (exported XML/CSV and evtx text dumps)."""

from __future__ import annotations

import re
from typing import Optional

from ..models import LogEntry, LogFormat, LogLevel
from ..utils import detect_log_level, parse_timestamp
from .base import BaseParser

# Windows Event Log text export format (from wevtutil or PowerShell):
# Log Name:      System
# Source:         Microsoft-Windows-Kernel-General
# Date:          1/15/2024 10:30:00 AM
# Event ID:      12
# Task Category: None
# Level:         Information
# Keywords:      (70)
# User:          SYSTEM
# Computer:      DESKTOP-ABC
# Description:   The operating system started at ...
#
# Also handles single-line CSV export format:
# "Information","1/15/2024 10:30:00 AM","Service Control Manager","System","7036","..."

# Multi-line block format detection
WEVTUTIL_FIELD_RE = re.compile(r"^(?P<key>[A-Za-z][A-Za-z\s]+?):\s+(?P<value>.*)$")

# CSV export: "Level","Date","Source","Log","EventID","Message"
CSV_EVENT_RE = re.compile(
    r'^"(?P<level>[^"]+)","(?P<time>[^"]+)","(?P<source>[^"]+)",'
    r'"(?P<log>[^"]+)","(?P<event_id>[^"]+)","(?P<message>[^"]*)"'
)

# PowerShell Get-WinEvent one-liner:
# TimeCreated         Id LevelDisplayName Message
# 1/15/2024 10:30:00  12 Information      The OS started ...
PS_EVENT_RE = re.compile(
    r"^(?P<time>\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\s[AP]M)?)\s+"
    r"(?P<event_id>\d+)\s+"
    r"(?P<level>\w+)\s+"
    r"(?P<message>.*)"
)

WINDOWS_LEVELS = {
    "information": LogLevel.INFO,
    "warning": LogLevel.WARNING,
    "error": LogLevel.ERROR,
    "critical": LogLevel.CRITICAL,
    "verbose": LogLevel.DEBUG,
    "audit success": LogLevel.INFO,
    "audit failure": LogLevel.WARNING,
}


class WindowsEventParser(BaseParser):
    """Parser for Windows Event Log exports (text, CSV, PowerShell)."""

    format_name = LogFormat.WINDOWS_EVENT

    def detect(self, lines: list[str]) -> bool:
        score = 0
        for line in lines[:20]:
            stripped = line.strip()
            if CSV_EVENT_RE.match(stripped):
                score += 1
            elif PS_EVENT_RE.match(stripped):
                score += 1
            elif WEVTUTIL_FIELD_RE.match(stripped):
                m = WEVTUTIL_FIELD_RE.match(stripped)
                if m and m.group("key").strip() in (
                    "Log Name", "Source", "Event ID", "Level", "Task Category",
                ):
                    score += 1
        threshold = max(1, len(lines[:20]) * 0.3)
        return score >= threshold

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        stripped = raw_line.strip()
        if not stripped:
            return None

        # CSV format
        m = CSV_EVENT_RE.match(stripped)
        if m:
            level_str = m.group("level").lower()
            level = WINDOWS_LEVELS.get(level_str, LogLevel.UNKNOWN)
            return LogEntry(
                line_number=line_number,
                raw=raw_line,
                timestamp=parse_timestamp(m.group("time")),
                level=level,
                message=m.group("message"),
                source=m.group("source"),
                extras={
                    "event_id": int(m.group("event_id")) if m.group("event_id").isdecimal() else m.group("event_id"),
                    "log_name": m.group("log"),
                },
            )

        # PowerShell one-liner format
        m = PS_EVENT_RE.match(stripped)
        if m:
            level_str = m.group("level").lower()
            level = WINDOWS_LEVELS.get(level_str, LogLevel.UNKNOWN)
            return LogEntry(
                line_number=line_number,
                raw=raw_line,
                timestamp=parse_timestamp(m.group("time")),
                level=level,
                message=m.group("message"),
                extras={
                    "event_id": int(m.group("event_id")),
                },
            )

        # wevtutil multi-line block: parse key-value pairs
        m = WEVTUTIL_FIELD_RE.match(stripped)
        if m:
            key = m.group("key").strip()
            value = m.group("value").strip()

            if key == "Description":
                level = detect_log_level(value)
                return LogEntry(
                    line_number=line_number,
                    raw=raw_line,
                    timestamp=None,
                    level=level if level != LogLevel.UNKNOWN else LogLevel.INFO,
                    message=value,
                    extras={"field": "description"},
                )

            if key == "Level":
                return LogEntry(
                    line_number=line_number,
                    raw=raw_line,
                    timestamp=None,
                    level=WINDOWS_LEVELS.get(value.lower(), LogLevel.UNKNOWN),
                    message=f"Level: {value}",
                    extras={"field": key.lower()},
                )

            # Other fields get stored but not returned as separate entries
            return None

        return None
