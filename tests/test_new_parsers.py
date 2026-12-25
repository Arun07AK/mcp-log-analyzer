"""Tests for Kubernetes, CloudWatch, and Windows Event Log parsers."""

from datetime import datetime

from mcp_log_analyzer.parsers.kubernetes import KubernetesParser
from mcp_log_analyzer.parsers.cloudwatch import CloudWatchParser
from mcp_log_analyzer.parsers.windows_event import WindowsEventParser
from mcp_log_analyzer.models import LogLevel


class TestKubernetesParser:
    parser = KubernetesParser()

    def test_detect_container_runtime(self):
        lines = [
            "2024-01-15T10:00:00.000000000Z stdout F Starting server",
            "2024-01-15T10:00:01.123456789Z stderr F Error: connection refused",
        ]
        assert self.parser.detect(lines) is True

    def test_detect_klog(self):
        lines = [
            "I0115 10:30:00.123456  12345 server.go:123] Starting server on :8080",
            "E0115 10:30:01.000000  12345 handler.go:45] Failed to process request",
        ]
        assert self.parser.detect(lines) is True

    def test_detect_negative(self):
        lines = ['192.168.1.1 - - [15/Jan/2024:10:30:00 +0000] "GET / HTTP/1.1" 200 1024']
        assert self.parser.detect(lines) is False

    def test_parse_container_stdout(self):
        line = "2024-01-15T10:00:00.000000000Z stdout F Application started on port 8080"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.INFO
        assert "Application started" in entry.message
        assert entry.extras.get("stream") == "stdout"
        assert entry.extras.get("partial") is False

    def test_parse_container_stderr(self):
        line = "2024-01-15T10:00:05.500000000Z stderr F Error: connection refused"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.ERROR
        assert entry.extras.get("stream") == "stderr"

    def test_parse_partial_line(self):
        line = "2024-01-15T10:00:25.100000000Z stdout P Graceful shutdown initiated"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.extras.get("partial") is True

    def test_parse_klog_info(self):
        line = "I0115 10:30:00.123456  12345 server.go:123] Server started"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.INFO
        assert entry.source == "server.go:123"

    def test_parse_klog_error(self):
        line = "E0115 10:30:01.000000  12345 handler.go:45] Failed to process request"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.ERROR

    def test_parse_klog_warning(self):
        line = "W0115 10:30:02.000000  12345 cache.go:99] Cache miss for key xyz"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.WARNING

    def test_parse_klog_fatal(self):
        line = "F0115 10:30:03.000000  12345 main.go:10] Cannot bind to port 8080"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.CRITICAL

    def test_klog_time(self):
        entry = self.parser.parse_line(1, "I0229 10:30:05.123456  12345 server.go:123] ok")
        assert entry is not None
        assert entry.timestamp == datetime(1904, 2, 29, 10, 30, 5)  # klog writes no year

        entry = self.parser.parse_line(1, "I1301 10:30:05.123456  12345 server.go:123] ok")
        assert entry is not None
        assert entry.timestamp is None

    def test_parse_invalid(self):
        assert self.parser.parse_line(1, "just some random text") is None


class TestCloudWatchParser:
    parser = CloudWatchParser()

    def test_detect_lambda(self):
        lines = [
            "START RequestId: a1b2c3d4-e5f6-7890-abcd-ef1234567890 Version: $LATEST",
            "2024-01-15T10:00:00.123Z a1b2c3d4-e5f6-7890-abcd-ef1234567890 INFO Initializing",
            "END RequestId: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            "REPORT RequestId: a1b2c3d4-e5f6-7890-abcd-ef1234567890 Duration: 100.00 ms",
        ]
        assert self.parser.detect(lines) is True

    def test_detect_negative(self):
        lines = ["Jan 15 10:30:00 myhost sshd[1234]: Connection from 10.0.0.1"]
        assert self.parser.detect(lines) is False

    def test_parse_lambda_log(self):
        line = "2024-01-15T10:00:00.123Z a1b2c3d4-e5f6-7890-abcd-ef1234567890 INFO Processing event"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.INFO
        assert "Processing event" in entry.message
        assert entry.extras.get("request_id") == "a1b2c3d4-e5f6-7890-abcd-ef1234567890"

    def test_parse_lambda_error(self):
        line = "2024-01-15T10:00:05.100Z b2c3d4e5-f6a7-8901-bcde-f12345678901 ERROR Failed to connect"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.ERROR

    def test_parse_start(self):
        line = "START RequestId: a1b2c3d4-e5f6-7890-abcd-ef1234567890 Version: $LATEST"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.extras.get("meta_type") == "START"

    def test_parse_report(self):
        line = "REPORT RequestId: a1b2c3d4-e5f6-7890-abcd-ef1234567890 Duration: 1477.00 ms Billed Duration: 1478 ms Memory Size: 256 MB Max Memory Used: 128 MB"
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.extras.get("meta_type") == "REPORT"
        assert entry.extras.get("duration") == 1477.0

    def test_parse_json_event(self):
        line = '{"timestamp": 1705312800000, "message": "Lambda cold start detected", "level": "info"}'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.INFO
        assert "cold start" in entry.message

    def test_parse_empty(self):
        assert self.parser.parse_line(1, "") is None
        assert self.parser.parse_line(1, "   ") is None


class TestWindowsEventParser:
    parser = WindowsEventParser()

    def test_detect_csv(self):
        lines = [
            '"Information","1/15/2024 10:00:00 AM","Service Control Manager","System","7036","Service started."',
            '"Error","1/15/2024 10:00:15 AM","Application Error","Application","1000","App crashed"',
        ]
        assert self.parser.detect(lines) is True

    def test_detect_negative(self):
        lines = ["2024-01-15T10:00:00.000Z stdout F Starting server"]
        assert self.parser.detect(lines) is False

    def test_parse_csv_info(self):
        line = '"Information","1/15/2024 10:00:00 AM","Service Control Manager","System","7036","The service entered the running state."'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.INFO
        assert entry.source == "Service Control Manager"
        assert entry.extras.get("event_id") == 7036
        assert entry.extras.get("log_name") == "System"

    def test_parse_csv_error(self):
        line = '"Error","1/15/2024 10:00:15 AM","Application Error","Application","1000","Faulting app"'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.ERROR

    def test_parse_csv_warning(self):
        line = '"Warning","1/15/2024 10:00:10 AM","DNS-Client","System","1014","DNS timeout"'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.WARNING

    def test_parse_csv_critical(self):
        line = '"Critical","1/15/2024 10:00:35 AM","Kernel-Power","System","41","Unexpected reboot"'
        entry = self.parser.parse_line(1, line)
        assert entry is not None
        assert entry.level == LogLevel.CRITICAL

    def test_parse_empty(self):
        assert self.parser.parse_line(1, "") is None
        assert self.parser.parse_line(1, "   ") is None
