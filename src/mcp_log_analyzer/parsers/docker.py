"""Docker log parsers (JSON driver and compose output)."""

from __future__ import annotations

import json
import re
from typing import Optional

from ..models import LogEntry, LogFormat, LogLevel
from ..utils import detect_log_level, parse_timestamp
from .base import BaseParser

# Docker JSON log driver format: {"log":"message\n","stream":"stdout","time":"2024-01-15T10:30:00.123Z"}
# Docker compose format: container_name  | message


class DockerJSONParser(BaseParser):
    """Parser for Docker JSON log driver output."""

    format_name = LogFormat.DOCKER_JSON

    def detect(self, lines: list[str]) -> bool:
        count = 0
        for line in lines[:10]:
            stripped = line.strip()
            if stripped.startswith("{"):
                try:
                    obj = json.loads(stripped)
                    if "log" in obj and "stream" in obj:
                        count += 1
                except (ValueError, RecursionError):
                    pass
        return count >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        stripped = raw_line.strip()
        if not stripped.startswith("{"):
            return None
        try:
            obj = json.loads(stripped)
        except (ValueError, RecursionError):
            return None

        if "log" not in obj:
            return None

        log = obj["log"]
        log_msg = log.rstrip("\n") if isinstance(log, str) else json.dumps(log)
        stream = obj.get("stream", "stdout")
        time_str = obj.get("time", "")
        attrs = obj.get("attrs")

        level = LogLevel.ERROR if stream == "stderr" else detect_log_level(log_msg)
        if level == LogLevel.UNKNOWN and stream == "stdout":
            level = LogLevel.INFO

        return LogEntry(
            line_number=line_number,
            raw=raw_line,
            timestamp=parse_timestamp(str(time_str)) if time_str else None,
            level=level,
            message=log_msg,
            extras={"stream": stream, "container": attrs.get("tag", "") if isinstance(attrs, dict) else ""},
        )

COMPOSE_RE = re.compile(r"^(?P<container>\S+)\s+\|\s+(?P<message>.*)$")


class DockerComposeParser(BaseParser):
    """Parser for Docker Compose log output."""

    format_name = LogFormat.DOCKER_COMPOSE

    def detect(self, lines: list[str]) -> bool:
        matches = sum(1 for ln in lines[:10] if COMPOSE_RE.match(ln))
        return matches >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        m = COMPOSE_RE.match(raw_line)
        if not m:
            return None

        msg = m.group("message")
        level = detect_log_level(msg)

        return LogEntry(
            line_number=line_number,
            raw=raw_line,
            timestamp=parse_timestamp(msg),
            level=level,
            message=msg,
            source=m.group("container"),
        )