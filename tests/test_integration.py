"""Integration tests — parse real log fixtures through the full pipeline."""

import asyncio
import json
from pathlib import Path


from mcp_log_analyzer.models import LogFormat, LogLevel
from mcp_log_analyzer.server import (
    _generate_summary, _level_counts, _parse_file, _pick_parser,
    log_analyze, log_parse, log_stats, log_timeline,
    LogAnalyzeInput, LogParseInput, LogStatsInput, LogTimelineInput,
)
from mcp_log_analyzer.analyzers.error_analyzer import analyze_errors
from mcp_log_analyzer.analyzers.pattern_analyzer import analyze_patterns
from mcp_log_analyzer.analyzers.anomaly_analyzer import analyze_anomalies
from mcp_log_analyzer.analyzers.timeline_analyzer import analyze_timeline
from mcp_log_analyzer.cache import ParseCache
from mcp_log_analyzer.utils import read_file_lines

FIXTURES = Path(__file__).parent / "fixtures"


class TestNginxIntegration:
    fixture = str(FIXTURES / "nginx_access.log")

    def test_format_detection(self):
        parser, entries = _parse_file(self.fixture)
        assert parser.format_name == LogFormat.NGINX_ACCESS

    def test_all_lines_parsed(self):
        parser, entries = _parse_file(self.fixture)
        assert len(entries) == 15

    def test_status_codes_extracted(self):
        parser, entries = _parse_file(self.fixture)
        statuses = [e.status_code for e in entries]
        assert 200 in statuses
        assert 404 in statuses
        assert 500 in statuses

    def test_ips_extracted(self):
        parser, entries = _parse_file(self.fixture)
        ips = {e.ip_address for e in entries}
        assert "192.168.1.1" in ips
        assert "10.0.0.1" in ips

    def test_errors_detected(self):
        parser, entries = _parse_file(self.fixture)
        errors = analyze_errors(entries)
        assert len(errors) >= 1

    def test_level_counts(self):
        parser, entries = _parse_file(self.fixture)
        counts = _level_counts(entries)
        assert counts.get("info", 0) >= 1
        assert counts.get("error", 0) >= 1
        assert counts.get("warning", 0) >= 1


class TestSyslogIntegration:
    fixture = str(FIXTURES / "syslog.log")

    def test_format_detection(self):
        parser, entries = _parse_file(self.fixture)
        assert parser.format_name == LogFormat.SYSLOG_RFC3164

    def test_all_lines_parsed(self):
        parser, entries = _parse_file(self.fixture)
        assert len(entries) == 15

    def test_hostnames_extracted(self):
        parser, entries = _parse_file(self.fixture)
        hostnames = {e.hostname for e in entries if e.hostname}
        assert "webserver" in hostnames

    def test_processes_extracted(self):
        parser, entries = _parse_file(self.fixture)
        sources = {e.source for e in entries if e.source}
        assert "sshd" in sources
        assert "kernel" in sources


class TestKubernetesIntegration:
    fixture = str(FIXTURES / "kubernetes.log")

    def test_format_detection(self):
        parser, entries = _parse_file(self.fixture)
        assert parser.format_name == LogFormat.KUBERNETES

    def test_all_lines_parsed(self):
        parser, entries = _parse_file(self.fixture)
        assert len(entries) == 15

    def test_stderr_is_error(self):
        parser, entries = _parse_file(self.fixture)
        stderr_entries = [e for e in entries if e.extras.get("stream") == "stderr"]
        assert len(stderr_entries) >= 2
        for e in stderr_entries:
            assert e.level in (LogLevel.ERROR, LogLevel.WARNING)

    def test_partial_flag(self):
        parser, entries = _parse_file(self.fixture)
        partial = [e for e in entries if e.extras.get("partial")]
        assert len(partial) >= 1


class TestCloudWatchIntegration:
    fixture = str(FIXTURES / "cloudwatch.log")

    def test_format_detection(self):
        parser, entries = _parse_file(self.fixture)
        assert parser.format_name == LogFormat.CLOUDWATCH

    def test_lambda_entries_parsed(self):
        parser, entries = _parse_file(self.fixture)
        info_entries = [e for e in entries if e.level == LogLevel.INFO]
        assert len(info_entries) >= 5

    def test_errors_detected(self):
        parser, entries = _parse_file(self.fixture)
        error_entries = [e for e in entries if e.level == LogLevel.ERROR]
        assert len(error_entries) >= 2

    def test_report_metadata(self):
        parser, entries = _parse_file(self.fixture)
        reports = [e for e in entries if e.extras.get("meta_type") == "REPORT"]
        assert len(reports) == 2
        assert reports[0].extras.get("duration") is not None


class TestWindowsEventIntegration:
    fixture = str(FIXTURES / "windows_event.csv")

    def test_format_detection(self):
        parser, entries = _parse_file(self.fixture)
        assert parser.format_name == LogFormat.WINDOWS_EVENT

    def test_entries_parsed(self):
        parser, entries = _parse_file(self.fixture)
        assert len(entries) == 10

    def test_levels_detected(self):
        parser, entries = _parse_file(self.fixture)
        levels = {e.level for e in entries}
        assert LogLevel.INFO in levels
        assert LogLevel.ERROR in levels
        assert LogLevel.WARNING in levels
        assert LogLevel.CRITICAL in levels

    def test_sources_extracted(self):
        parser, entries = _parse_file(self.fixture)
        sources = {e.source for e in entries if e.source}
        assert "Service Control Manager" in sources


class TestJSONIntegration:
    fixture = str(FIXTURES / "json_structured.log")

    def test_format_detection(self):
        parser, entries = _parse_file(self.fixture)
        assert parser.format_name == LogFormat.JSON

    def test_all_lines_parsed(self):
        parser, entries = _parse_file(self.fixture)
        assert len(entries) == 10

    def test_error_grouping(self):
        parser, entries = _parse_file(self.fixture)
        errors = analyze_errors(entries)
        # 3 "Connection pool exhausted" errors should group together
        pool_errors = [g for g in errors if "pool" in g.pattern.lower() or "connection" in g.pattern.lower()]
        assert len(pool_errors) >= 1
        assert pool_errors[0].count >= 3


class TestFullPipeline:
    """Test the complete analysis pipeline on a fixture."""

    fixture = str(FIXTURES / "nginx_access.log")

    def test_analysis_summary(self):
        parser, entries = _parse_file(self.fixture)
        errors = analyze_errors(entries)
        analyze_timeline(entries)  # verify no crash
        anomalies = analyze_anomalies(entries)
        patterns = analyze_patterns(entries)

        summary = _generate_summary(
            self.fixture, parser.format_name, len(entries),
            entries, errors, anomalies, patterns,
        )
        assert "nginx_access.log" in summary
        assert "nginx_access" in summary

    def test_timeline_produced(self):
        parser, entries = _parse_file(self.fixture)
        timeline = analyze_timeline(entries)
        assert sum(b.total for b in timeline) == len(entries) == 15


class TestMixedTimezones:
    def test_tools_accept_times_with_and_without_an_offset(self, tmp_path):
        log = tmp_path / "compose.log"
        log.write_text(
            'web-1  | 10.0.0.1 - - [15/Jan/2024:10:00:00 +0000] "GET / HTTP/1.1" 502 157 "-" "curl"\n'
            "web-1  | 2024-01-15 10:00:01 ERROR worker exited\n"
            "web-1  | 2024/01/15 10:00:02 [error] 29#29: *1 connect() failed\n"
        )
        path = str(log)
        for call in (
            log_analyze(LogAnalyzeInput(file_path=path)),
            log_parse(LogParseInput(file_path=path)),
            log_stats(LogStatsInput(file_path=path)),
            log_timeline(LogTimelineInput(file_path=path)),
        ):
            assert "error" not in json.loads(asyncio.run(call))


class TestCache:
    """Test the caching layer."""

    def test_cache_hit(self):
        cache = ParseCache(max_entries=4)
        fixture = str(FIXTURES / "nginx_access.log")

        # First parse — populates cache
        sample = []
        for _, line in read_file_lines(fixture, max_lines=50):
            sample.append(line)
        parser = _pick_parser(sample)

        from mcp_log_analyzer.models import LogEntry
        entries: list[LogEntry] = []
        for line_no, line in read_file_lines(fixture, max_lines=50000):
            entry = parser.parse_line(line_no, line)
            if entry is not None:
                entries.append(entry)

        cache.put(fixture, 50000, parser, entries)

        # Should hit cache
        result = cache.get(fixture, 50000)
        assert result is not None
        cached_parser, cached_entries = result
        assert cached_parser.format_name == LogFormat.NGINX_ACCESS
        assert len(cached_entries) == len(entries)

    def test_cache_miss_different_max_lines(self):
        cache = ParseCache(max_entries=4)
        fixture = str(FIXTURES / "nginx_access.log")

        from mcp_log_analyzer.parsers.generic import GenericParser
        cache.put(fixture, 50000, GenericParser(), [])
        assert cache.get(fixture, 1000) is None

    def test_cache_drops_old_versions_of_a_growing_file(self, tmp_path):
        from mcp_log_analyzer.parsers.generic import GenericParser
        cache = ParseCache(max_entries=4)
        log = tmp_path / "app.log"

        log.write_text("one\n")
        cache.put(str(log), 100, GenericParser(), [])
        log.write_text("one\ntwo\n")
        cache.put(str(log), 100, GenericParser(), [])
        cache.put(str(log), 200, GenericParser(), [])

        assert cache.get(str(log), 100) is not None
        assert cache.get(str(log), 200) is not None
        assert cache.size == 2

    def test_lines_written_while_reading_are_seen_next_time(self, tmp_path, monkeypatch):
        log = tmp_path / "app.log"
        log.write_text("INFO one\n")

        def read_while_the_app_writes(path, **options):
            yield from read_file_lines(path, **options)
            if options.get("max_lines") == 100:
                with open(log, "a") as fh:
                    fh.write("INFO more\n")

        monkeypatch.setattr("mcp_log_analyzer.server.read_file_lines", read_while_the_app_writes)
        assert len(_parse_file(str(log), max_lines=100)[1]) == 1
        assert len(_parse_file(str(log), max_lines=100)[1]) == 2

    def test_cache_invalidate(self):
        cache = ParseCache(max_entries=4)
        fixture = str(FIXTURES / "nginx_access.log")

        from mcp_log_analyzer.parsers.generic import GenericParser
        cache.put(fixture, 100, GenericParser(), [])
        assert cache.get(fixture, 100) is not None

        cache.invalidate(fixture)
        assert cache.get(fixture, 100) is None

    def test_cache_lru_eviction(self):
        cache = ParseCache(max_entries=2)
        f1 = str(FIXTURES / "nginx_access.log")
        f2 = str(FIXTURES / "syslog.log")
        f3 = str(FIXTURES / "kubernetes.log")

        from mcp_log_analyzer.parsers.generic import GenericParser
        cache.put(f1, 100, GenericParser(), [])
        cache.put(f2, 100, GenericParser(), [])
        assert cache.size == 2

        # Adding f3 should evict f1 (LRU)
        cache.put(f3, 100, GenericParser(), [])
        assert cache.size == 2
        assert cache.get(f1, 100) is None
        assert cache.get(f2, 100) is not None
        assert cache.get(f3, 100) is not None

    def test_cache_is_limited_by_total_lines(self):
        cache = ParseCache(max_lines=100)
        files = [str(FIXTURES / name) for name in ("nginx_access.log", "syslog.log", "kubernetes.log")]

        from mcp_log_analyzer.models import LogEntry
        from mcp_log_analyzer.parsers.generic import GenericParser
        line = LogEntry(line_number=1, raw="", message="")
        for path in files:
            cache.put(path, 50, GenericParser(), [line] * 50)
        assert [cache.get(path, 50) is not None for path in files] == [False, True, True]

        # The newest file stays even if it is over the limit, so that it is not read again for each tool
        cache.put(files[0], 500, GenericParser(), [line] * 500)
        assert cache.get(files[0], 500) is not None
        assert cache.size == 1

    def test_cache_clear(self):
        cache = ParseCache(max_entries=4)
        fixture = str(FIXTURES / "nginx_access.log")
        from mcp_log_analyzer.parsers.generic import GenericParser
        cache.put(fixture, 100, GenericParser(), [])
        cache.clear()
        assert cache.size == 0
