"""Apache access and error log parsers."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from ..models import AccessLogEntry, LogEntry, LogFormat, LogLevel
from ..utils import parse_timestamp
from .base import BaseParser

# Apache combined log format (same as nginx combined)
APACHE_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+'
    r'(?P<ident>\S+)\s+'
    r'(?P<user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\S+)'
    r'(?:\s+"(?P<referrer>[^"]*)")?'
    r'(?:\s+"(?P<agent>[^"]*)")?'
)

# Apache error log (2.4+):
# [Day Mon DD HH:MM:SS.usec YYYY] [module:level] [pid PID:tid TID] [client IP:port] message
APACHE_ERROR_RE = re.compile(
    r'^\[(?P<time>[^\]]+)\]\s+'
    r'\[(?:(?P<module>\w+):)?(?P<level>\w+)\]\s+'
    r'(?:\[pid\s+(?P<pid>\d+)(?::tid\s+\d+)?\]\s+)?'
    r'(?:\[client\s+(?P<client>[^\]]+)\]\s+)?'
    r'(?P<message>.*)'
)

APACHE_LEVELS = {
    "emerg": LogLevel.EMERGENCY,
    "alert": LogLevel.ALERT,
    "crit": LogLevel.CRITICAL,
    "error": LogLevel.ERROR,
    "warn": LogLevel.WARNING,
    "notice": LogLevel.NOTICE,
    "info": LogLevel.INFO,
    "debug": LogLevel.DEBUG,
    "trace1": LogLevel.TRACE,
    "trace2": LogLevel.TRACE,
    "trace3": LogLevel.TRACE,
    "trace4": LogLevel.TRACE,
    "trace5": LogLevel.TRACE,
    "trace6": LogLevel.TRACE,
    "trace7": LogLevel.TRACE,
    "trace8": LogLevel.TRACE,
}

STATUS_LEVELS = {
    2: LogLevel.INFO,
    3: LogLevel.INFO,
    4: LogLevel.WARNING,
    5: LogLevel.ERROR,
}

class ApacheAccessParser(BaseParser):
    """Parser for Apache combined access log format."""

    format_name = LogFormat.APACHE_ACCESS

    def detect(self, lines: list[str]) -> bool:
        matches = sum(1 for ln in lines[:10] if APACHE_ACCESS_RE.match(ln))
        return matches >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[AccessLogEntry]:
        m = APACHE_ACCESS_RE.match(raw_line)
        if not m:
            return None

        status = int(m.group("status"))
        size_str = m.group("size")
        size = int(size_str) if size_str.isdecimal() else 0 if size_str == "-" else None

        request = m.group("request")
        method, path = "", ""
        if request:
            parts = request.split(" ", 2)
            method = parts[0] if len(parts) >= 1 else ""
            path = parts[1] if len(parts) >= 2 else ""

        level = STATUS_LEVELS.get(status // 100, LogLevel.UNKNOWN)

        return AccessLogEntry(
            line_number=line_number,
            raw=raw_line,
            timestamp=parse_timestamp(m.group("time")),
            level=level,
            message=request,
            ip_address=m.group("ip"),
            method=method,
            path=path,
            status_code=status,
            response_size=size,
            referrer=m.group("referrer") or None,
            user_agent=m.group("agent") or None,
        )


def _parse_error_time(text: str) -> Optional[datetime]:
    """Parse "Mon Jan 15 10:30:00.123456 2024"; parse_timestamp would miss the year at the end."""
    try:
        return datetime.strptime(re.sub(r"\.\d+", "", text), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return parse_timestamp(text)


class ApacheErrorParser(BaseParser):
    """Parser for Apache error log format."""

    format_name = LogFormat.APACHE_ERROR

    def detect(self, lines: list[str]) -> bool:
        matches = sum(1 for ln in lines[:10] if APACHE_ERROR_RE.match(ln))
        return matches >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        m = APACHE_ERROR_RE.match(raw_line)
        if not m:
            return None

        level_str = m.group("level").lower()
        level = APACHE_LEVELS.get(level_str, LogLevel.UNKNOWN)

        pid = int(m.group("pid")) if m.group("pid") else None

        return LogEntry(
            line_number=line_number,
            raw=raw_line,
            timestamp=_parse_error_time(m.group("time")),
            level=level,
            message=m.group("message"),
            pid=pid,
            source=m.group("module"),
            extras={"client": m.group("client")} if m.group("client") else {},
        )