"""Pydantic models for MCP Log Analyzer."""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field


class LogLevel(str, enum.Enum):
    """Severity levels for log entries."""
    EMERGENCY = "emergency"
    ALERT = "alert"
    CRITICAL = "critical"
    ERROR = "error"
    WARNING = "warning"
    NOTICE = "notice"
    INFO = "info"
    DEBUG = "debug"
    TRACE = "trace"
    UNKNOWN = "unknown"


class LogFormat(str, enum.Enum):
    """Supported log formats."""
    NGINX_ACCESS = "nginx_access"
    NGINX_ERROR = "nginx_error"
    APACHE_ACCESS = "apache_access"
    APACHE_ERROR = "apache_error"
    SYSLOG_RFC3164 = "syslog_rfc3164"
    SYSLOG_RFC5424 = "syslog_rfc5424"
    JSON = "json"
    DOCKER_JSON = "docker_json"
    DOCKER_COMPOSE = "docker_compose"
    KUBERNETES = "kubernetes"
    CLOUDWATCH = "cloudwatch"
    WINDOWS_EVENT = "windows_event"
    GENERIC = "generic"
    UNKNOWN = "unknown"


class LogEntry(BaseModel):
    """A single parsed log entry."""
    line_number: int = Field(description="Original line number in file")
    raw: str = Field(description="Original raw log line")
    timestamp: Optional[datetime] = Field(default=None, description="Parsed timestamp")
    level: LogLevel = Field(default=LogLevel.UNKNOWN, description="Log severity level")
    message: str = Field(default="", description="Log message content")
    source: Optional[str] = Field(default=None, description="Source process or component")
    hostname: Optional[str] = Field(default=None, description="Hostname if available")
    pid: Optional[int] = Field(default=None, description="Process ID if available")
    extras: dict[str, Any] = Field(default_factory=dict, description="Format-specific extra fields")


class AccessLogEntry(LogEntry):
    """Extended entry for HTTP access logs (nginx/apache)."""
    ip_address: Optional[str] = Field(default=None, description="Client IP address")
    method: Optional[str] = Field(default=None, description="HTTP method")
    path: Optional[str] = Field(default=None, description="Request path")
    status_code: Optional[int] = Field(default=None, description="HTTP status code")
    response_size: Optional[int] = Field(default=None, description="Response body size in bytes")
    referrer: Optional[str] = Field(default=None, description="HTTP referrer")
    user_agent: Optional[str] = Field(default=None, description="Client user agent")
    response_time: Optional[float] = Field(default=None, description="Response time in seconds")


class ErrorGroup(BaseModel):
    """A group of similar errors."""
    pattern: str = Field(description="Representative error message or pattern")
    count: int = Field(description="Number of occurrences")
    level: LogLevel = Field(description="Severity level")
    first_seen: Optional[datetime] = Field(default=None, description="Timestamp of first occurrence")
    last_seen: Optional[datetime] = Field(default=None, description="Timestamp of last occurrence")
    sample_messages: list[str] = Field(default_factory=list, description="Sample messages (up to 3)")
    line_numbers: list[int] = Field(default_factory=list, description="Line numbers of occurrences")


class TimelineBucket(BaseModel):
    """Aggregated metrics for a time window."""
    start: datetime = Field(description="Bucket start time")
    end: datetime = Field(description="Bucket end time")
    total: int = Field(default=0, description="Total entries in bucket")
    errors: int = Field(default=0, description="Error count")
    warnings: int = Field(default=0, description="Warning count")
    info: int = Field(default=0, description="Info count")
    debug: int = Field(default=0, description="Debug count")
    error_rate: float = Field(default=0.0, description="Errors per total entries")


class AnomalyReport(BaseModel):
    """A detected anomaly in the logs."""
    anomaly_type: str = Field(description="Type: spike, drop, new_error, pattern_break")
    description: str = Field(description="Human-readable description")
    severity: str = Field(description="low, medium, high, critical")
    timestamp: Optional[datetime] = Field(default=None, description="When the anomaly occurred")
    metric: str = Field(default="", description="Which metric is anomalous")
    expected_value: Optional[float] = Field(default=None, description="Expected value")
    actual_value: Optional[float] = Field(default=None, description="Actual observed value")
    z_score: Optional[float] = Field(default=None, description="Z-score of the anomaly")


class PatternMatch(BaseModel):
    """A detected repeating pattern in logs."""
    pattern_type: str = Field(description="Type: periodic, storm, degradation, burst")
    description: str = Field(description="Human-readable description")
    frequency: Optional[str] = Field(default=None, description="How often it repeats")
    affected_lines: int = Field(default=0, description="Number of lines involved")
    confidence: float = Field(default=0.0, description="Confidence score 0-1")
    sample_entries: list[str] = Field(default_factory=list, description="Sample log lines")


class ParseResult(BaseModel):
    """Result of parsing a log file."""
    format_detected: LogFormat = Field(description="Detected log format")
    total_lines: int = Field(description="Total lines in file")
    parsed_lines: int = Field(description="Successfully parsed lines")
    failed_lines: int = Field(description="Lines read that gave no entry, blank ones aside")
    entries: list[LogEntry] = Field(default_factory=list, description="Parsed entries")
    date_range_start: Optional[datetime] = Field(default=None)
    date_range_end: Optional[datetime] = Field(default=None)


class AnalysisResult(BaseModel):
    """Full analysis result for a log file."""
    file_path: str = Field(description="Path to analyzed file")
    format_detected: LogFormat = Field(description="Detected log format")
    total_lines: int = Field(description="Total number of lines")
    parsed_lines: int = Field(description="Successfully parsed lines")
    date_range_start: Optional[datetime] = Field(default=None)
    date_range_end: Optional[datetime] = Field(default=None)
    level_counts: dict[str, int] = Field(default_factory=dict, description="Count by log level")
    top_errors: list[ErrorGroup] = Field(default_factory=list, description="Top errors by frequency")
    timeline: list[TimelineBucket] = Field(default_factory=list, description="Error timeline")
    anomalies: list[AnomalyReport] = Field(default_factory=list, description="Detected anomalies")
    patterns: list[PatternMatch] = Field(default_factory=list, description="Detected patterns")
    summary: str = Field(default="", description="Plain-English summary")


class ComparisonResult(BaseModel):
    """Result of comparing two log files or time periods."""
    new_errors: list[ErrorGroup] = Field(default_factory=list, description="Errors only in the second set")
    resolved_errors: list[ErrorGroup] = Field(default_factory=list, description="Errors only in the first set")
    frequency_changes: list[dict[str, Any]] = Field(default_factory=list, description="Errors with changed frequency")
    summary: str = Field(default="", description="Plain-English comparison summary")


class SearchResult(BaseModel):
    """Result from searching logs."""
    query: str = Field(description="The search query used")
    total_matches: int = Field(description="Total matching lines")
    matches: list[LogEntry] = Field(default_factory=list, description="Matching log entries")


class StatsResult(BaseModel):
    """Quick statistics for a log file."""
    file_path: str = Field(description="Path to the file")
    total_lines: int = Field(description="Total number of lines")
    format_detected: LogFormat = Field(description="Detected format")
    date_range_start: Optional[datetime] = Field(default=None)
    date_range_end: Optional[datetime] = Field(default=None)
    level_counts: dict[str, int] = Field(default_factory=dict)
    top_ips: list[dict[str, Any]] = Field(default_factory=list, description="Top IP addresses (access logs)")
    top_paths: list[dict[str, Any]] = Field(default_factory=list, description="Top request paths")
    top_status_codes: list[dict[str, Any]] = Field(default_factory=list, description="Top HTTP status codes")
    response_time_p50: Optional[float] = Field(default=None, description="Median response time")
    response_time_p95: Optional[float] = Field(default=None, description="95th percentile response time")
    response_time_p99: Optional[float] = Field(default=None, description="99th percentile response time")
