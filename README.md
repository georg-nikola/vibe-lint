# vibe-lint

A lightweight security scanner for AI-generated Python code.

LLMs are fast, but they make predictable mistakes: they invent package names that don't exist, hardcode secrets, write SQL that's injectable, and skip rate limiting on auth endpoints. vibe-lint catches these patterns before they reach production — as a pre-commit hook, a CI step, or a one-off scan.

---

## Install

```bash
pip install vibe-lint
```

Requires Python 3.10+.

---

## Quick Start

```bash
# Scan the current directory
vibe-lint scan .

# Scan specific paths
vibe-lint scan src/ scripts/

# Exit 1 only on CRITICAL findings (looser gate)
vibe-lint scan . --fail-on CRITICAL

# Skip slow PyPI lookups (great for pre-commit)
vibe-lint scan . --offline

# Get machine-readable output
vibe-lint scan . --format json
vibe-lint scan . --format sarif   # GitHub Code Scanning compatible
```

vibe-lint exits with code `1` when it finds issues at or above the configured severity threshold (default: `HIGH`). Exit code `0` means clean.

---

## What It Checks

| Rule | Severity | What It Catches |
|------|----------|----------------|
| VL001 | CRITICAL | **Hardcoded secrets** — API keys, tokens, and passwords assigned directly in source code |
| VL002 | HIGH | **Hallucinated packages** — `import` statements for packages that don't exist on PyPI |
| VL003 | HIGH | **SQL injection** — queries assembled with f-strings, `.format()`, or `+` concatenation |
| VL004 | HIGH | **JWT algorithm confusion** — `decode()` called without specifying `algorithms` |
| VL004b | CRITICAL | **JWT verification disabled** — `verify_signature: False` passed to `decode()` |
| VL005 | MEDIUM | **Debug flags** — `DEBUG=True`, `app.run(debug=True)`, and similar left enabled |
| VL006 | MEDIUM | **Swallowed exceptions** — bare `except:` or `except Exception: pass` that hide errors |
| VL007 | MEDIUM | **Missing input validation** — route handlers reading raw request data without Pydantic, Marshmallow, etc. |
| VL008 | HIGH | **Wildcard CORS** — `allow_origins=["*"]` allowing any origin |
| VL009 | HIGH | **Unprotected auth endpoints** — login/register/token routes with no rate-limiting decorator |

Rules are AST-based, not regex — they understand Python syntax rather than just matching strings.

---

## CLI Reference

```
vibe-lint scan [PATHS]... [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--format`, `-f` | `console` | Output format: `console`, `json`, `sarif` |
| `--fail-on` | `HIGH` | Minimum severity to exit 1. One of: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `--disable`, `-d` | — | Disable a rule by ID (e.g. `-d VL005`). Repeatable. |
| `--offline` | `false` | Skip PyPI lookups — faster, works without internet |
| `--config`, `-c` | auto-detect | Path to a `.vibe-lint.toml` config file |

```bash
vibe-lint version   # Print version info
```

---

## Configuration

Drop a `.vibe-lint.toml` at your project root and you won't need to pass flags every time:

```toml
[vibe-lint]
fail_on = "HIGH"
output_format = "console"
offline = false

# Skip generated or test files
ignore_patterns = [
    "*/migrations/*",
    "*/tests/*",
]

# Silence specific rules
disabled_rules = ["VL005"]

# Run only these rules (overrides disabled_rules if set)
enabled_rules = []
```

CLI flags always take precedence over the config file.

---

## Pre-commit Integration

Add vibe-lint as a pre-commit hook so it runs automatically before every commit:

```yaml
repos:
  - repo: https://github.com/your-org/vibe-lint
    rev: v0.1.0
    hooks:
      - id: vibe-lint
        args: ["--offline"]   # Skip PyPI checks for speed in pre-commit
```

---

## CI Integration (GitHub Actions)

```yaml
- name: Run vibe-lint
  run: |
    pip install vibe-lint
    vibe-lint scan src/ --format sarif > results.sarif

- name: Upload to Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

---

## Development

```bash
# Install with dev dependencies
pip install -e ".[dev]"

# Run the test suite
pytest

# Run with coverage report
pytest --cov=vibe_lint --cov-report=term-missing

# Lint and format
ruff check src/ tests/
ruff format src/ tests/
```

---

## License

MIT
