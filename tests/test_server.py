"""Tests for what the MCP tools send back."""

import asyncio
import json
from pathlib import Path
from typing import get_type_hints

import pytest

from mcp_log_analyzer import server
from mcp_log_analyzer.server import (
    LogAnalyzeInput, LogCompareInput, LogErrorsInput, LogParseInput, LogSearchInput, LogTailInput,
    log_analyze, log_compare, log_errors, log_parse, log_search, log_tail,
)


def call(tool, params) -> dict:
    return json.loads(asyncio.run(tool(params)))


def search(path, pattern, **options) -> dict:
    return call(log_search, LogSearchInput(file_path=str(path), pattern=pattern, **options))


class TestLevelFilter:
    @pytest.fixture
    def log(self, tmp_path):
        log = tmp_path / "app.log"
        log.write_text("ERROR disk full\njust some text\nWARN disk nearly full\n")
        return log

    def test_misspelled_level_is_an_error(self, log):
        for result in (
            search(log, "disk", level="eror"),
            call(log_tail, LogTailInput(file_path=str(log), level="eror")),
        ):
            assert "Unknown level 'eror'" in result["error"]
            assert "warning" in result["error"]

    @pytest.mark.parametrize("level, message", [
        ("error", "disk full"), ("WARN", "disk nearly full"), ("unknown", "just some text"),
    ])
    def test_known_levels_still_filter(self, log, level, message):
        tail = call(log_tail, LogTailInput(file_path=str(log), level=level))
        assert [line["message"] for line in tail["lines"]] == [message]
        assert [m["message"] for m in search(log, ".", level=level)["matches"]] == [message]


class TestSearch:
    def test_total_counts_matches_beyond_max_results(self, tmp_path):
        log = tmp_path / "app.log"
        log.write_text("ERROR disk full\n" * 7 + "INFO ok\n")
        result = search(log, "disk", max_results=3)
        assert [m["line_number"] for m in result["matches"]] == [1, 2, 3]
        assert result["total_matches"] == 7

    def test_searches_the_whole_file(self, tmp_path):
        log = tmp_path / "big.log"
        log.write_text("INFO ok\n" * 50_001 + "ERROR needle\n")
        result = search(log, "needle")
        assert [m["line_number"] for m in result["matches"]] == [50_002]


class TestParseCounts:
    def test_counts_the_lines_of_the_file_and_those_without_an_entry(self, tmp_path):
        log = tmp_path / "app.log"
        log.write_text('{"level": "info", "message": "up"}\nnot json\n\n' + '{"message": "x"}\n' * 7)

        everything = call(log_parse, LogParseInput(file_path=str(log)))
        assert everything["total_lines"] == 10
        assert (everything["parsed_lines"], everything["failed_lines"]) == (8, 1)

        part = call(log_parse, LogParseInput(file_path=str(log), offset=2, max_lines=3))
        assert part["total_lines"] == 10
        assert (part["parsed_lines"], part["failed_lines"]) == (2, 0)


class TestMissingYear:
    def test_klog_lines_take_the_year_of_the_dated_lines_around_them(self, tmp_path):
        log = tmp_path / "pod.log"
        log.write_text(
            "E1231 23:59:50.000000  1 server.go:1] before\n"
            "2024-12-31T23:59:55.000000000Z stdout F last year\n"
            "2025-01-01T00:00:05.000000000Z stdout F new year\n"
            "E1231 23:59:59.000000  1 server.go:1] late\n"
            "E0101 00:00:10.000000  1 server.go:1] after\n"
        )
        entries = call(log_parse, LogParseInput(file_path=str(log)))["entries"]
        assert [e["timestamp"] for e in entries] == [
            "2024-12-31T23:59:50", "2024-12-31T23:59:55", "2025-01-01T00:00:05",
            "2024-12-31T23:59:59", "2025-01-01T00:00:10",
        ]
        timeline = call(log_analyze, LogAnalyzeInput(file_path=str(log)))["timeline"]
        assert [bucket["total"] for bucket in timeline] == [3, 2]


def test_empty_file_has_no_specific_format(tmp_path):
    log = tmp_path / "empty.log"
    log.write_text("")
    result = call(log_parse, LogParseInput(file_path=str(log)))
    assert (result["format_detected"], result["entries"]) == ("generic", [])


class TestStableOrder:
    """Sets of strings come out in a different order in each run of Python."""

    def test_samples_are_in_file_order(self, tmp_path):
        log = tmp_path / "app.log"
        log.write_text("".join(f"ERROR worker 1000{n} died\n" for n in (3, 1, 3, 4, 5)))
        group, = call(log_errors, LogErrorsInput(file_path=str(log)))["error_groups"]
        assert group["sample_messages"] == [f"worker 1000{n} died" for n in (3, 1, 4)]

    def test_equal_frequency_changes_are_in_file_order(self, tmp_path):
        names = ["disk", "net", "cpu", "fan", "bus", "ram"]
        before, after = tmp_path / "before.log", tmp_path / "after.log"
        before.write_text("".join(f"ERROR {name} broke\n" for name in names))
        after.write_text("".join(f"ERROR {name} broke\n" for name in names * 2))
        params = LogCompareInput(file_path_a=str(before), file_path_b=str(after))
        changes = call(log_compare, params)["frequency_changes"]
        assert [change["pattern"].split()[0] for change in changes] == names


def test_every_tool_answers_in_compact_json():
    log = str(Path(__file__).parent / "fixtures" / "nginx_access.log")
    arguments = {
        "log_search": {"file_path": log, "pattern": "."},
        "log_compare": {"file_path_a": log, "file_path_b": log},
    }
    names = [tool.name for tool in asyncio.run(server.mcp.list_tools())]
    assert len(names) == 8
    for name in names:
        tool = getattr(server, name)
        params = get_type_hints(tool)["params"](**arguments.get(name, {"file_path": log}))
        reply = asyncio.run(tool(params))
        assert "error" not in json.loads(reply)
        assert reply == json.dumps(json.loads(reply), separators=(",", ":")), name
