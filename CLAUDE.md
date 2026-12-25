# CLAUDE.md

## What This Is

MCP Log Analyzer — a Model Context Protocol server that parses, searches, and analyzes log files locally. Zero network calls, zero telemetry.

## Architecture

```
server.py          — FastMCP server, 8 tools, parser registry, caching integration
models.py          — Pydantic models (LogEntry, AccessLogEntry, ErrorGroup, etc.)
utils.py           — File I/O, timestamp parsing, format detection helpers
cache.py           — LRU cache keyed by (path, mtime, size, max_lines), at most 32 files and 200,000 lines
parsers/           — One file per format, all extend BaseParser
analyzers/         — Error grouping, pattern detection, anomaly detection, timeline
```

## Adding a New Parser

1. Create `src/mcp_log_analyzer/parsers/your_format.py`
2. Subclass `BaseParser`, set `format_name` to a new `LogFormat` enum value
3. Implement `detect(lines) -> bool` (test against first 10 lines, threshold >= 50%)
4. Implement `parse_line(line_number, raw_line) -> LogEntry | None`
5. Add the enum value to `LogFormat` in `models.py`
6. Register the parser in `PARSERS` list in `server.py` (before `GenericParser`)
7. Add tests in `tests/test_new_parsers.py` (detect + parse + negative cases)
8. Add a fixture file in `tests/fixtures/`

## Adding an Analyzer

1. Create `src/mcp_log_analyzer/analyzers/your_analyzer.py`
2. Accept `list[LogEntry]`, return list of result models
3. Import and call from `server.py` in relevant tools
4. Add tests in `tests/test_analyzers.py`

## Running

```bash
pip install -e ".[dev]"    # Install with dev deps
pytest -v                  # Run tests
ruff check src/ tests/     # Lint
mypy src/mcp_log_analyzer/ # Type check
```

## Key Patterns

- All parsers use `detect()` with >= 50% match threshold on first 10 lines
- Use `parse_timestamp()` from utils for timestamp extraction
- Use `detect_log_level()` from utils for level detection
- Return `AccessLogEntry` (not `LogEntry`) for HTTP access logs
- Parsed results are cached by file path + mtime + size + max_lines (`log_search`, `log_parse` and `log_tail` read the file directly)
- No external dependencies beyond `mcp[cli]` and `pydantic`

## Git Rules

- Never add `Co-Authored-By` lines in commits
