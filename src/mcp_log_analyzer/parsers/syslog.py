"""Syslog RFC 3164 and RFC 5424 parsers."""

from __future__ import annotations

import re
from typing import Optional

from ..models import LogEntry, LogFormat, LogLevel
from ..utils import parse_timestamp
from .base import BaseParser

# RFC 3164: Jan 15 10:30:00 hostname process[pid]: message
RFC3164_RE = re.compile(
    r'^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+'
    r'(?:(?P<process>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s+)?'
    r'(?P<message>.*)'
)

# RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
RFC5424_RE = re.compile(
    r'^<(?P<pri>\d+)>(?P<version>\d+)\s+'
    r'(?P<time>\S+)\s+'
    r'(?P<host>\S+)\s+'
    r'(?P<app>\S+)\s+'
    r'(?P<procid>\S+)\s+'
    r'(?P<msgid>\S+)\s+'
    r'(?P<sd>(?:\[.+?\])+|-)\s*'
    r'(?P<message>.*)'
)

# Syslog severity levels (RFC 5424 numerical codes)
SYSLOG_SEVERITY: dict[int, LogLevel] = {
    0: LogLevel.EMERGENCY,
    1: LogLevel.ALERT,
    2: LogLevel.CRITICAL,
    3: LogLevel.ERROR,
    4: LogLevel.WARNING,
    5: LogLevel.NOTICE,
    6: LogLevel.INFO,
    7: LogLevel.DEBUG,
}

class SyslogRFC3164Parser(BaseParser):
    """Parser for RFC 3164 syslog format."""

    format_name = LogFormat.SYSLOG_RFC3164

    def detect(self, lines: list[str]) -> bool:
        matches = sum(1 for ln in lines[:10] if RFC3164_RE.match(ln))
        return matches >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        m = RFC3164_RE.match(raw_line)
        if not m:
            return None

        from ..utils import detect_log_level
        level = detect_log_level(m.group("message"))
        pid = int(m.group("pid")) if m.group("pid") else None

        return LogEntry(
            line_number=line_number,
            raw=raw_line,
            timestamp=parse_timestamp(m.group("time")),
            level=level,
            message=m.group("message"),
            hostname=m.group("host"),
            source=m.group("process"),
            pid=pid,
        )


class SyslogRFC5424Parser(BaseParser):
    """Parser for RFC 5424 syslog format."""

    format_name = LogFormat.SYSLOG_RFC5424

    def detect(self, lines: list[str]) -> bool:
        matches = sum(1 for ln in lines[:10] if RFC5424_RE.match(ln))
        return matches >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        m = RFC5424_RE.match(raw_line)
        if not m:
            return None

        pri = int(m.group("pri"))
        severity = pri % 8
        facility = pri // 8
        level = SYSLOG_SEVERITY.get(severity, LogLevel.UNKNOWN)

        procid = m.group("procid")
        pid = int(procid) if procid != "-" and procid.isdigit() else None

        return LogEntry(
            line_number=line_number,
            raw=raw_line,
            timestamp=parse_timestamp(m.group("time")),
            level=level,
            message=m.group("message"),
            hostname=m.group("host"),
            source=m.group("app") if m.group("app") != "-" else None,
            pid=pid,
            extras={
                "facility": facility,
                "severity": severity,
                "msgid": m.group("msgid") if m.group("msgid") != "-" else None,
                "structured_data": m.group("sd") if m.group("sd") != "-" else None,
            },
        )