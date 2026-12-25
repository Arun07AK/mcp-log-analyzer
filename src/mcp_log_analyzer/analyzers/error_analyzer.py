"""Error categorization and grouping analyzer."""

from __future__ import annotations

import re
from collections import defaultdict

from ..models import ErrorGroup, LogEntry
from ..utils import is_error_level, is_warning_level, truncate


def analyze_errors(
    entries: list[LogEntry],
    top_n: int = 20,
    include_warnings: bool = True,
) -> list[ErrorGroup]:
    """Group errors by similarity and return top error groups.

    Normalizes error messages to group similar errors together
    (e.g., different IDs, timestamps, IPs are treated as the same error).

    Args:
        entries: Parsed log entries.
        top_n: Number of top error groups to return.
        include_warnings: Whether to include warnings in addition to errors.

    Returns:
        List of ErrorGroup sorted by frequency (descending).
    """
    error_entries = [
        e for e in entries
        if is_error_level(e.level) or (include_warnings and is_warning_level(e.level))
    ]

    if not error_entries:
        return []

    # Group by normalized message
    groups: dict[str, list[LogEntry]] = defaultdict(list)
    for entry in error_entries:
        key = _normalize_message(entry.message)
        groups[key].append(entry)

    # Build ErrorGroup objects
    result: list[ErrorGroup] = []
    for pattern, group_entries in groups.items():
        timestamps = [e.timestamp for e in group_entries if e.timestamp is not None]
        samples = list(dict.fromkeys(truncate(e.message, 200) for e in group_entries[:5]))[:3]

        result.append(
            ErrorGroup(
                pattern=truncate(pattern, 200),
                count=len(group_entries),
                level=group_entries[0].level,
                first_seen=min(timestamps) if timestamps else None,
                last_seen=max(timestamps) if timestamps else None,
                sample_messages=samples,
                line_numbers=[e.line_number for e in group_entries[:100]],
            )
        )

    result.sort(key=lambda g: g.count, reverse=True)
    return result[:top_n]

def _normalize_message(message: str) -> str:
    """Normalize an error message for grouping.

    Replaces variable parts (IPs, numbers, UUIDs, paths) with placeholders
    so similar errors get grouped together.
    """
    msg = message
    # Replace UUIDs
    msg = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "<UUID>", msg)
    # Replace IP addresses
    msg = re.sub(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "<IP>", msg)
    # Replace hex sequences (8+ chars)
    msg = re.sub(r"0x[0-9a-fA-F]{4,}", "<HEX>", msg)
    # Replace long numbers (5+ digits)
    msg = re.sub(r"\b\d{5,}\b", "<NUM>", msg)
    # Replace file paths
    msg = re.sub(r"/[\w./\-]+", "<PATH>", msg)
    # Replace quoted strings
    msg = re.sub(r'"[^"]{20,}"', '"<STR>"', msg)
    # Collapse whitespace
    msg = re.sub(r"\s+", " ", msg).strip()
    return msg

def categorize_error(message: str) -> str:
    """Categorize an error message into a high-level type."""
    msg_lower = message.lower()

    categories = [
        ("connection", ["connection refused", "connection reset", "connection timed out", "connect failed", "econnrefused", "econnreset"]),
        ("timeout", ["timeout", "timed out", "deadline exceeded", "request timeout"]),
        ("permission", ["permission denied", "access denied", "forbidden", "unauthorized", "eacces", "eperm"]),
        ("not_found", ["not found", "no such file", "enoent", "404", "does not exist"]),
        ("out_of_memory", ["out of memory", "oom", "enomem", "memory allocation", "heap"]),
        ("disk", ["no space left", "disk full", "enospc", "i/o error", "read-only file system"]),
        ("dns", ["dns", "name resolution", "resolve", "nxdomain", "getaddrinfo"]),
        ("ssl_tls", ["ssl", "tls", "certificate", "handshake failed", "x509"]),
        ("authentication", ["auth", "login failed", "invalid credentials", "token expired"]),
        ("rate_limit", ["rate limit", "throttl", "too many requests", "429"]),
        ("internal", ["internal server error", "500", "segfault", "panic", "fatal", "assertion"]),
        ("database", ["sql", "database", "query failed", "deadlock", "constraint violation"]),
    ]

    for category, keywords in categories:
        if any(kw in msg_lower for kw in keywords):
            return category

    return "other"