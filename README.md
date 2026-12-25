# MCP Log Analyzer

> Your logs, analyzed by AI — locally, privately, instantly.

[![CI](https://github.com/Arun07AK/mcp-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/Arun07AK/mcp-log-analyzer/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

An MCP (Model Context Protocol) server that gives AI assistants the power to parse, search, and analyze any log file on your machine. Everything runs **100% locally** — no data ever leaves your computer.

## Features

- **Multi-format parsing** — Nginx, Apache, syslog, JSON, Docker, and custom formats auto-detected
- **Error categorization** — Groups similar errors, classifies by type (connection, timeout, permission, etc.)
- **Pattern detection** — Finds error storms, periodic errors, gradual degradation, repeated bursts
- **Anomaly flagging** — Z-score based detection of unusual error rates and traffic patterns
- **Timeline analysis** — Error rate over time, peak hours, spike detection
- **Severity breakdown** — Counts by level (error, warning, info, debug)
- **Natural language summaries** — Plain-English explanation of what's going wrong
- **Privacy-first** — Fully local, no network calls, no telemetry

## Installation

```bash
# Clone the repository
git clone https://github.com/Arun07AK/mcp-log-analyzer.git
cd mcp-log-analyzer

# Install
pip install -e .
```

### Claude Desktop Configuration

Add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "log-analyzer": {
      "command": "mcp-log-analyzer"
    }
  }
}
```

Or if using `uvx`:

```json
{
  "mcpServers": {
    "log-analyzer": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Arun07AK/mcp-log-analyzer", "mcp-log-analyzer"]
    }
  }
}
```

## Tools

| Tool | Description |
|------|-------------|
| `log_analyze` | Full analysis — format detection, error grouping, patterns, anomalies, summary |
| `log_search` | Search with regex, filter by level, time range |
| `log_parse` | Parse and return structured entries |
| `log_errors` | Extract errors/warnings grouped by type and frequency |
| `log_timeline` | Error rate over time with spike detection |
| `log_compare` | Compare two log files — new errors, resolved, frequency changes |
| `log_tail` | Last N lines with optional level filtering |
| `log_stats` | Quick stats — line counts, top IPs, endpoints, status codes, response times |

## Usage Examples

**"What's going wrong in my nginx logs?"**
```
→ log_analyze with file_path="/var/log/nginx/error.log"
```

**"Show me all 500 errors from the last hour"**
```
→ log_search with file_path="/var/log/nginx/access.log", pattern="\" 500 "
```

**"Did the deploy introduce new errors?"**
```
→ log_compare with file_path_a="before.log", file_path_b="after.log"
```

**"What are the top endpoints getting hit?"**
```
→ log_stats with file_path="/var/log/nginx/access.log"
```

## Supported Formats

| Format | Auto-detected | Notes |
|--------|:---:|-------|
| Nginx access (combined) | ✅ | IP, method, path, status, size, referrer, user-agent |
| Nginx error | ✅ | Timestamp, level, PID, message |
| Apache access (combined) | ✅ | Same fields as nginx combined |
| Apache error (2.4+) | ✅ | Module, level, PID, client, message |
| Syslog RFC 3164 | ✅ | Timestamp, hostname, process, PID, message |
| Syslog RFC 5424 | ✅ | Full structured data, facility, severity |
| JSON lines | ✅ | Auto-detects timestamp, level, message fields |
| Docker JSON driver | ✅ | Container, stream, timestamp, message |
| Docker Compose | ✅ | Container name, message |
| Generic / custom | ✅ | Regex fallback for timestamps, levels, stack traces |

## Architecture

```
src/mcp_log_analyzer/
├── server.py            # MCP server — 8 tools
├── models.py            # Pydantic data models
├── utils.py             # File I/O, timestamp parsing, format detection
├── parsers/
│   ├── base.py          # Abstract base parser
│   ├── nginx.py         # Nginx access + error
│   ├── apache.py        # Apache access + error
│   ├── syslog.py        # RFC 3164 + 5424
│   ├── json_log.py      # JSON lines
│   ├── docker.py        # Docker JSON + Compose
│   └── generic.py       # Fallback parser
└── analyzers/
    ├── error_analyzer.py    # Error grouping + categorization
    ├── pattern_analyzer.py  # Storm, periodic, degradation detection
    ├── anomaly_analyzer.py  # Z-score anomaly detection
    └── timeline_analyzer.py # Time-bucketed metrics
```

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest -v

# Lint
ruff check src/ tests/
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

MIT — see [LICENSE](LICENSE).

## Author

**Arun AK** — [github.com/Arun07AK](https://github.com/Arun07AK)