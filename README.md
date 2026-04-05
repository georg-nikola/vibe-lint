# vibe-lint

Lightweight pre-commit / CI scanner specifically tuned for AI-generated Python code anti-patterns.

## Installation

```bash
pip install vibe-lint
```

## Usage

```bash
# Scan current directory
vibe-lint scan .

# Scan specific paths
vibe-lint scan src/ tests/

# Output as JSON
vibe-lint scan . --format json

# Output as SARIF (for GitHub Code Scanning)
vibe-lint scan . --format sarif

# Fail only on CRITICAL findings
vibe-lint scan . --fail-on CRITICAL

# Disable specific rules
vibe-lint scan . --disable VL001 --disable VL002

# Skip PyPI validation (offline mode)
vibe-lint scan . --offline
```

## Rules

| ID | Name | Severity | Description |
|----|------|----------|-------------|
| VL001 | hardcoded-secrets | CRITICAL | Detects hardcoded API keys, tokens, passwords |
| VL002 | suspicious-packages | HIGH | Detects imports of packages not on PyPI (slopsquatting) |
| VL003 | sql-injection | HIGH | Detects SQL built via string concatenation |
| VL004 | jwt-missing-algorithm | HIGH | JWT decode without specifying algorithms |
| VL004b | jwt-verify-disabled | CRITICAL | JWT decode with verify=False |
| VL005 | debug-flags | MEDIUM | Debug flags left enabled |
| VL006 | bare-exception-suppression | MEDIUM | Bare except clauses that swallow errors |
| VL007 | missing-input-validation | MEDIUM | Route handlers using raw request data without validation |
| VL008 | insecure-cors | HIGH | CORS configured with wildcard origins |
| VL009 | missing-rate-limiting | HIGH | Auth endpoints without rate limiting |

## Configuration

Create a `.vibe-lint.toml` in your project root:

```toml
[vibe-lint]
fail_on = "HIGH"
output_format = "console"
offline = false
disabled_rules = []
ignore_patterns = ["*/migrations/*"]
```

## Pre-commit

```yaml
repos:
  - repo: https://github.com/your-org/vibe-lint
    rev: v0.1.0
    hooks:
      - id: vibe-lint
        args: ["--offline"]
```

## GitHub Actions

```yaml
- uses: your-org/vibe-lint@v0.1.0
  with:
    paths: "src/"
    fail-on: "HIGH"
```

## License

MIT
