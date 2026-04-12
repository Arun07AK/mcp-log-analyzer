# Contributing to MCP Log Analyzer

Thank you for your interest in contributing! Here's how you can help.

## Development Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/Arun07AK/mcp-log-analyzer.git
   cd mcp-log-analyzer
   ```

2. Create a virtual environment:
   ```bash
   python -m venv .venv
   source .venv/bin/activate
   ```

3. Install in development mode:
   ```bash
   pip install -e ".[dev]"
   ```

4. Run the tests:
   ```bash
   pytest
   ```

## Adding a New Parser

1. Create a new file in `src/mcp_log_analyzer/parsers/`
2. Extend `BaseParser` from `parsers/base.py`
3. Implement `detect()` and `parse_line()` methods
4. Register the parser in `parsers/__init__.py`
5. Add tests with sample log lines in `tests/test_parsers.py`

## Adding a New Analyzer

1. Create a new file in `src/mcp_log_analyzer/analyzers/`
2. Accept a list of `LogEntry` objects as input
3. Return a well-typed Pydantic model
4. Add tests in `tests/test_analyzers.py`

## Code Style

- We use **Ruff** for linting: `ruff check .`
- Type hints are required on all public functions
- Docstrings on all public classes and methods

## Pull Requests

- Fork the repo and create a feature branch
- Write tests for new functionality
- Ensure all tests pass before submitting
- Keep commits atomic and messages descriptive

## Reporting Issues

Open an issue with:
- Log format or sample (redacted)
- Expected vs. actual behavior
- Python version and OS

## License

By contributing, you agree that your contributions will be licensed under the MIT License.