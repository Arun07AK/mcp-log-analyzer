"""Kubernetes log parser."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from ..models import LogEntry, LogFormat, LogLevel
from ..utils import NO_YEAR, detect_log_level, parse_timestamp
from .base import BaseParser

# Kubernetes log format (from kubectl logs / container runtime):
# 2024-01-15T10:30:00.123456789Z stdout F message
# Also handles klog format used by K8s components:
# I0115 10:30:00.123456  12345 server.go:123] message
KUBE_CONTAINER_RE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+"
    r"(?P<stream>stdout|stderr)\s+"
    r"(?P<tag>[FP])\s+"
    r"(?P<message>.*)"
)

KLOG_RE = re.compile(
    r"^(?P<level>[IWEF])(?P<date>\d{4})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<tid>\d+)\s+"
    r"(?P<source>[^]]+)\]\s*"
    r"(?P<message>.*)"
)

KLOG_LEVELS = {
    "I": LogLevel.INFO,
    "W": LogLevel.WARNING,
    "E": LogLevel.ERROR,
    "F": LogLevel.CRITICAL,
}


def _parse_klog_time(date: str, clock: str) -> Optional[datetime]:
    """Parse "0115" and "10:30:00.123456"."""
    try:
        return datetime(
            NO_YEAR, int(date[:2]), int(date[2:]),
            int(clock[0:2]), int(clock[3:5]), int(clock[6:8]),
        )
    except ValueError:
        return None


class KubernetesParser(BaseParser):
    """Parser for Kubernetes container logs and klog-format component logs."""

    format_name = LogFormat.KUBERNETES

    def detect(self, lines: list[str]) -> bool:
        container_matches = sum(1 for ln in lines[:10] if KUBE_CONTAINER_RE.match(ln))
        klog_matches = sum(1 for ln in lines[:10] if KLOG_RE.match(ln))
        total = container_matches + klog_matches
        return total >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        # Try container runtime format first
        m = KUBE_CONTAINER_RE.match(raw_line)
        if m:
            stream = m.group("stream")
            msg = m.group("message")
            level = LogLevel.ERROR if stream == "stderr" else detect_log_level(msg)
            if level == LogLevel.UNKNOWN:
                level = LogLevel.INFO

            return LogEntry(
                line_number=line_number,
                raw=raw_line,
                timestamp=parse_timestamp(m.group("time")),
                level=level,
                message=msg,
                extras={
                    "stream": stream,
                    "partial": m.group("tag") == "P",
                },
            )

        # Try klog format
        m = KLOG_RE.match(raw_line)
        if m:
            level = KLOG_LEVELS.get(m.group("level"), LogLevel.UNKNOWN)
            source = m.group("source")

            return LogEntry(
                line_number=line_number,
                raw=raw_line,
                timestamp=_parse_klog_time(m.group("date"), m.group("time")),
                level=level,
                message=m.group("message"),
                source=source,
                extras={"tid": int(m.group("tid"))},
            )

        return None
