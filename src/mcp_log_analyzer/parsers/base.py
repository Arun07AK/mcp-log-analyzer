"""Base parser interface for log formats."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional

from ..models import LogEntry, LogFormat


class BaseParser(ABC):
    """Abstract base class for log parsers."""

    format_name: LogFormat = LogFormat.UNKNOWN

    @abstractmethod
    def detect(self, lines: list[str]) -> bool:
        """Return True if this parser can handle the given sample lines."""
        ...

    @abstractmethod
    def parse_line(self, line_number: int, raw_line: str) -> Optional[LogEntry]:
        """Parse a single log line and return a LogEntry, or None on failure."""
        ...

    def parse_lines(self, lines: list[tuple[int, str]]) -> list[LogEntry]:
        """Parse multiple lines, skipping failures."""
        entries: list[LogEntry] = []
        for line_no, raw in lines:
            entry = self.parse_line(line_no, raw)
            if entry is not None:
                entries.append(entry)
        return entries