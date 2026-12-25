"""AWS CloudWatch Logs parser."""

from __future__ import annotations

import json
import re
from typing import Optional

from ..models import LogEntry, LogFormat, LogLevel
from ..utils import detect_log_level, parse_timestamp
from .base import BaseParser

# CloudWatch Logs Insights export format:
# @timestamp                @message
# 2024-01-15 10:30:00.000   ERROR Something failed
#
# CloudWatch JSON events (from aws logs get-log-events / filter-log-events):
# {"timestamp": 1705312200000, "message": "...", "ingestionTime": ...}
#
# Lambda log format:
# START RequestId: abc-123 Version: $LATEST
# 2024-01-15T10:30:00.123Z abc-123 INFO message
# END RequestId: abc-123
# REPORT RequestId: abc-123 Duration: 123.45 ms ...

LAMBDA_RE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z)\s+"
    r"(?P<request_id>[a-f0-9-]+)\s+"
    r"(?P<level>[A-Z]+)\s+"
    r"(?P<message>.*)"
)

LAMBDA_META_RE = re.compile(
    r"^(?P<type>START|END|REPORT)\s+RequestId:\s+(?P<request_id>[a-f0-9-]+)\s*(?P<rest>.*)"
)

CW_INSIGHTS_RE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2}\.\d+)\s+(?P<message>.*)"
)


class CloudWatchParser(BaseParser):
    """Parser for AWS CloudWatch Logs (Lambda, Insights exports, JSON events)."""

    format_name = LogFormat.CLOUDWATCH

    def detect(self, lines: list[str]) -> bool:
        score = 0
        for line in lines[:10]:
            stripped = line.strip()
            if LAMBDA_RE.match(stripped) or LAMBDA_META_RE.match(stripped):
                score += 1
            elif stripped.startswith("{"):
                try:
                    obj = json.loads(stripped)
                    # Only match CloudWatch JSON if it has CW-specific fields
                    if "ingestionTime" in obj or "logStreamName" in obj or "eventId" in obj:
                        score += 1
                except (ValueError, TypeError, RecursionError):
                    pass
        return score >= len(lines[:10]) * 0.5

    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        stripped = raw_line.strip()
        if not stripped:
            return None

        # Lambda structured log line
        m = LAMBDA_RE.match(stripped)
        if m:
            level = detect_log_level(m.group("level"))
            if level == LogLevel.UNKNOWN:
                level = LogLevel.INFO
            return LogEntry(
                line_number=line_number,
                raw=raw_line,
                timestamp=parse_timestamp(m.group("time")),
                level=level,
                message=m.group("message"),
                extras={"request_id": m.group("request_id")},
            )

        # Lambda START/END/REPORT lines
        m = LAMBDA_META_RE.match(stripped)
        if m:
            meta_type = m.group("type")
            level = LogLevel.INFO
            rest = m.group("rest")
            extras: dict = {"request_id": m.group("request_id"), "meta_type": meta_type}

            if meta_type == "REPORT" and rest:
                # Parse REPORT fields: Duration: 123.45 ms  Billed Duration: 200 ms ...
                for field_match in re.finditer(r"(\w[\w\s]*?):\s+([\d.]+)\s*(\w+)?", rest):
                    key = field_match.group(1).strip().lower().replace(" ", "_")
                    val = field_match.group(2)
                    extras[key] = float(val) if "." in val else int(val)

            return LogEntry(
                line_number=line_number,
                raw=raw_line,
                timestamp=None,
                level=level,
                message=stripped,
                extras=extras,
            )

        # CloudWatch JSON event
        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
                msg = obj.get("message", "")
                ts_val = obj.get("timestamp")
                ts = None
                if isinstance(ts_val, (int, float)):
                    # Epoch milliseconds
                    from datetime import datetime
                    try:
                        ts = datetime.fromtimestamp(ts_val / 1000 if ts_val > 1e12 else ts_val)
                    except (ValueError, OverflowError, OSError):
                        pass  # not a time; keep the line without one
                elif isinstance(ts_val, str):
                    ts = parse_timestamp(ts_val)

                level = detect_log_level(msg)
                if level == LogLevel.UNKNOWN:
                    level = detect_log_level(obj.get("level", ""))
                if level == LogLevel.UNKNOWN:
                    level = LogLevel.INFO

                return LogEntry(
                    line_number=line_number,
                    raw=raw_line,
                    timestamp=ts,
                    level=level,
                    message=msg,
                    extras={k: v for k, v in obj.items() if k not in ("message", "timestamp", "level")},
                )
            except (ValueError, TypeError, RecursionError):
                pass

        return None
