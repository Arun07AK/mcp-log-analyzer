"""Tests for what the MCP tools send back."""

import asyncio
import json

import pytest

from mcp_log_analyzer.server import (
    LogParseInput, LogSearchInput, LogTailInput, log_parse, log_search, log_tail,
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
