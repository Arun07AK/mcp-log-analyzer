"""Tests for log parsers."""

from datetime import datetime, timedelta, timezone

import pytest

from mcp_log_analyzer.parsers.nginx import NginxAccessParser, NginxErrorParser
from mcp_log_analyzer.parsers.syslog import SyslogRFC3164Parser, SyslogRFC5424Parser
from mcp_log_analyzer.parsers.json_log import JSONLogParser
from mcp_log_analyzer.parsers.docker import DockerJSONParser, DockerComposeParser
from mcp_log_analyzer.parsers.apache import ApacheAccessParser, ApacheErrorParser
from mcp_log_analyzer.parsers.cloudwatch import CloudWatchParser
from mcp_log_analyzer.parsers.generic import GenericParser
from mcp_log_analyzer.parsers.windows_event import WindowsEventParser
from mcp_log_analyzer.models import LogLevel
from mcp_log_analyzer.utils import parse_timestamp


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2024-02-29T10:30:05.123Z", datetime(2024, 2, 29, 10, 30, 5)),
        ("2024-01-15T10:30:05+05:30 msg", datetime(2024, 1, 15, 10, 30, 5)),
        ("at 2024-01-15 10:30:05,123 INFO", datetime(2024, 1, 15, 10, 30, 5)),
        (
            "15/Jan/2024:10:30:05 -0330",
            datetime(2024, 1, 15, 10, 30, 5, tzinfo=timezone(-timedelta(hours=3, minutes=30))),
        ),
        ("Dec  5 10:30:05 host", datetime(1904, 12, 5, 10, 30, 5)),
        ("Feb 29 10:30:05 host", datetime(1904, 2, 29, 10, 30, 5)),
        ("Feb 30 10:30:05 host", None),
        ("2024-02-30 10:30:05", None),
        ("15/Foo/2024:10:30:05 +0000", None),
        ("no time here", None),
    ],
)
def test_parse_timestamp(text, expected):
    assert parse_timestamp(text) == expected


class TestNginxAccessParser:
    parser = NginxAccessParser()

    def test_detect(self):
        lines = [
            '192.168.1.1 - - [15/Jan/2024:10:30:00 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"',
            '10.0.0.1 - admin [15/Jan/2024:10:30:01 +0000] "POST /api/login HTTP/1.1" 401 256 "-" "curl/7.88"',
        ]
        assert self.parser.detect(lines) is True

    def test_detect_negative(self):
        lines = ["Jan 15 10:30:00 myhost sshd[1234]: Connection from 10.0.0.1"]
        assert self.parser.detect(lines) is False

    def test_parse_line(self):
        line = '192.168.1.1 - - [15/Jan/2024:10:30:00 +0000] "GET /index.html HTTP/1.1" 200 1024 "http://example.com" "Mozilla/5.0"'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.ip_address == "192.168.1.1"
        assert entry.method == "GET"
        assert entry.path == "/index.html"
        assert entry.status_code == 200
        assert entry.response_size == 1024
        assert entry.level == LogLevel.INFO
    def test_parse_error_status(self):
        line = '10.0.0.1 - - [15/Jan/2024:10:30:00 +0000] "GET /missing HTTP/1.1" 404 0 "-" "Mozilla/5.0"'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.status_code == 404
        assert entry.level == LogLevel.WARNING

    def test_parse_500(self):
        line = '10.0.0.1 - - [15/Jan/2024:10:30:00 +0000] "GET /broken HTTP/1.1" 500 0 "-" "Mozilla/5.0"'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.status_code == 500
        assert entry.level == LogLevel.ERROR


class TestNginxErrorParser:
    parser = NginxErrorParser()

    def test_detect(self):
        lines = ['2024/01/15 10:30:00 [error] 1234#5678: *99 connect() failed (111: Connection refused)']
        assert self.parser.detect(lines) is True

    def test_parse_line(self):
        line = '2024/01/15 10:30:00 [error] 1234#5678: *99 connect() failed (111: Connection refused)'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.ERROR
        assert entry.pid == 1234
        assert "connect()" in entry.message
        assert entry.timestamp == datetime(2024, 1, 15, 10, 30, 0)


class TestSyslogRFC3164Parser:
    parser = SyslogRFC3164Parser()

    def test_detect(self):
        lines = ["Jan 15 10:30:00 myhost sshd[1234]: Connection from 10.0.0.1"]
        assert self.parser.detect(lines) is True

    def test_parse_line(self):
        line = "Jan 15 10:30:00 myhost sshd[1234]: Failed password for root from 10.0.0.1"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.hostname == "myhost"
        assert entry.source == "sshd"
        assert entry.pid == 1234

class TestSyslogRFC5424Parser:
    parser = SyslogRFC5424Parser()

    def test_detect(self):
        lines = ["<34>1 2024-01-15T10:30:00.000Z myhost myapp 1234 ID1 - Application started"]
        assert self.parser.detect(lines) is True

    def test_parse_line(self):
        line = "<34>1 2024-01-15T10:30:00.000Z myhost myapp 1234 ID1 - Application started"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.hostname == "myhost"
        assert entry.source == "myapp"
        assert entry.pid == 1234
        assert "Application started" in entry.message


class TestJSONLogParser:
    parser = JSONLogParser()

    def test_detect(self):
        lines = ['{"timestamp": "2024-01-15T10:30:00Z", "level": "error", "message": "Something failed"}']
        assert self.parser.detect(lines) is True

    def test_detect_negative(self):
        lines = ["Not a JSON line at all"]
        assert self.parser.detect(lines) is False

    def test_parse_line(self):
        line = '{"timestamp": "2024-01-15T10:30:00Z", "level": "error", "message": "DB connection lost", "service": "api"}'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.ERROR
        assert "DB connection lost" in entry.message
        assert entry.source == "api"


class TestDockerJSONParser:
    parser = DockerJSONParser()

    def test_detect(self):
        lines = ['{"log":"Starting server\\n","stream":"stdout","time":"2024-01-15T10:30:00.000Z"}']
        assert self.parser.detect(lines) is True

    def test_parse_line(self):
        line = '{"log":"Error: connection refused\\n","stream":"stderr","time":"2024-01-15T10:30:00.000Z"}'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.ERROR
        assert "connection refused" in entry.message


class TestDockerComposeParser:
    parser = DockerComposeParser()

    def test_detect(self):
        lines = ["web-1  | 2024-01-15 10:30:00 INFO Starting application"]
        assert self.parser.detect(lines) is True

    def test_parse_line(self):
        line = "web-1  | 2024-01-15 10:30:00 ERROR Failed to connect to database"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.source == "web-1"
        assert entry.level == LogLevel.ERROR

class TestApacheAccessParser:
    parser = ApacheAccessParser()

    def test_parse_line(self):
        line = '192.168.1.1 - - [15/Jan/2024:10:30:00 +0000] "GET /page.html HTTP/1.1" 200 5120 "-" "Mozilla/5.0"'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.ip_address == "192.168.1.1"
        assert entry.status_code == 200


class TestApacheErrorParser:
    parser = ApacheErrorParser()

    def test_parse_line(self):
        line = "[Mon Jan 15 10:30:00.123456 2024] [core:error] [pid 1234] [client 10.0.0.1:8080] File does not exist: /var/www/missing"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.ERROR
        assert entry.pid == 1234
        assert entry.timestamp == datetime(2024, 1, 15, 10, 30, 0)

    def test_leap_day(self):
        entry = self.parser.parse_line(1, "[Thu Feb 29 10:30:00 2024] [error] [client 10.0.0.1] msg")
        assert entry is not None
        assert entry.timestamp == datetime(2024, 2, 29, 10, 30, 0)


class TestGenericParser:
    parser = GenericParser()

    def test_detect_always_true(self):
        assert self.parser.detect(["anything"]) is True

    def test_parse_with_level(self):
        line = "2024-01-15 10:30:00 ERROR Something went wrong"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.ERROR

    def test_parse_empty_line(self):
        entry = self.parser.parse_line(1, "")
        assert entry is None

    def test_parse_info(self):
        line = "2024-01-15 10:30:00 INFO Server started on port 8080"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.INFO


ACCESS = '10.0.0.1 - - [15/Jan/2024:10:30:00 +0000] "GET / HTTP/1.1" 200 1.5k "-" "curl"'


@pytest.mark.parametrize("parser, line, field, value", [
    (NginxAccessParser(), ACCESS, "response_size", None),
    (ApacheAccessParser(), ACCESS, "response_size", None),
    (DockerJSONParser(), '{"log": 123, "stream": "stdout"}', "message", "123"),
    (DockerJSONParser(), '{"log": {"msg": "up"}, "stream": "stdout"}', "message", '{"msg": "up"}'),
    (DockerJSONParser(), '{"log": "up", "attrs": null}', "message", "up"),
    (DockerJSONParser(), '{"log": "up", "time": 1.5}', "timestamp", None),
    (CloudWatchParser(), '{"message": "up", "timestamp": 1e300}', "message", "up"),
    (CloudWatchParser(), '{"message": "up", "timestamp": NaN}', "timestamp", None),
    (SyslogRFC5424Parser(), "<14>1 2024-01-15T10:30:00Z web app \u00b2 ID1 - up", "pid", None),
    (WindowsEventParser(), '"Error","1/15/2024 10:30:00 AM","SCM","System","\u00b2","up"', "message", "up"),
])
def test_an_odd_value_does_not_stop_the_file(parser, line, field, value):
    entry = parser.parse_line(1, line)
    assert entry is not None
    assert getattr(entry, field) == value


@pytest.mark.parametrize("value", ["9" * 5000, "[" * 100_000 + "]" * 100_000], ids=["digits", "nesting"])
@pytest.mark.parametrize("parser", [JSONLogParser(), DockerJSONParser(), CloudWatchParser()])
def test_json_that_python_refuses_is_not_an_entry(parser, value):
    line = f'{{"log": "up", "message": "up", "stream": "stdout", "n": {value}}}'
    assert parser.detect([line]) is False
    assert parser.parse_line(1, line) is None


@pytest.mark.parametrize("fields, level", [
    ('"level": 10', LogLevel.TRACE), ('"level": 20', LogLevel.DEBUG), ('"level": 30', LogLevel.INFO),
    ('"level": 40', LogLevel.WARNING), ('"level": 50', LogLevel.ERROR), ('"level": 60', LogLevel.CRITICAL),
    ('"level": 35', LogLevel.UNKNOWN), ('"level": true', LogLevel.UNKNOWN), ('"level": [50]', LogLevel.UNKNOWN),
    ('"priority": 50', LogLevel.UNKNOWN), ('"level": "error"', LogLevel.ERROR),
])
def test_json_level_numbers(fields, level):
    entry = JSONLogParser().parse_line(1, f'{{{fields}, "msg": "x"}}')
    assert entry is not None
    assert entry.level == level
