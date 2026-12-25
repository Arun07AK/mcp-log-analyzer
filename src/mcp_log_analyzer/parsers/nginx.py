"""Nginx access and error log parsers."""

from __future__ import annotations

import re
from typing import Optional

from ..models import AccessLogEntry, LogEntry, LogFormat, LogLevel
from ..utils import parse_timestamp
from .base import BaseParser

# Combined log format:
# 127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://ref" "Mozilla/..."
NGINX_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+'           # client IP
    r'(?P<ident>\S+)\s+'         # ident
    r'(?P<user>\S+)\s+'          # remote user
    r'\[(?P<time>[^\]]+)\]\s+'   # timestamp
    r'"(?P<request>[^"]*)"\s+'   # request line
    r'(?P<status>\d{3})\s+'      # status code
    r'(?P<size>\S+)'             # response size
    r'(?:\s+"(?P<referrer>[^"]*)")?'   # referrer (optional)
    r'(?:\s+"(?P<agent>[^"]*)")?'      # user-agent (optional)
)

# Nginx error log format:
# 2024/01/15 10:30:00 [error] 1234#5678: *99 message
NGINX_ERROR_RE = re.compile(
    r'^(?P<time>\d{4}/\d{2}/\d{2}\s\d{2}:\d{2}:\d{2})\s+'
    r'\[(?P<level>\w+)\]\s+'
    r'(?P<pid>\d+)#(?P<tid>\d+):\s*'
    r'(?:\*\d+\s+)?'
    r'(?P<message>.*)'
)

NGINX_ERROR_LEVELS = {
    "emerg": LogLevel.EMERGENCY,
    "alert": LogLevel.ALERT,
    "crit": LogLevel.CRITICAL,
    "error": LogLevel.ERROR,
    "warn": LogLevel.WARNING,
    "notice": LogLevel.NOTICE,
    "info": LogLevel.INFO,
    "debug": LogLevel.DEBUG,
}

STATUS_LEVELS = {
    2: LogLevel.INFO,
    3: LogLevel.INFO,
    4: LogLevel.WARNING,
    5: LogLevel.ERROR,
}

class NginxAccessParser(BaseParser):
    """Parser for nginx combined access log format."""

    format_name = LogFormat.NGINX_ACCESS

    def detect(self, lines: list[str]) -> bool:
        matches = sum(1 for ln in lines[:10] if NGINX_ACCESS_RE.match(ln))
        return matches >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[AccessLogEntry]:
        m = NGINX_ACCESS_RE.match(raw_line)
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


class NginxErrorParser(BaseParser):
    """Parser for nginx error log format."""

    format_name = LogFormat.NGINX_ERROR

    def detect(self, lines: list[str]) -> bool:
        matches = sum(1 for ln in lines[:10] if NGINX_ERROR_RE.match(ln))
        return matches >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        m = NGINX_ERROR_RE.match(raw_line)
        if not m:
            return None

        level_str = m.group("level").lower()
        level = NGINX_ERROR_LEVELS.get(level_str, LogLevel.UNKNOWN)

        return LogEntry(
            line_number=line_number,
            raw=raw_line,
            timestamp=parse_timestamp(m.group("time").replace("/", "-")),
            level=level,
            message=m.group("message"),
            pid=int(m.group("pid")),
            extras={"tid": int(m.group("tid"))},
        )