from __future__ import annotations
import ast
import re
from pathlib import Path
from .base import RuleMetadata, make_finding
from ..models import Finding, Location, Severity

_METADATA = RuleMetadata(
    id="VL001",
    name="hardcoded-secrets",
    description="Detects hardcoded secrets such as API keys, tokens, and passwords in source code.",
    default_severity=Severity.CRITICAL,
    category="secrets",
)

# Variable name patterns that suggest a secret
_SECRET_NAME_RE = re.compile(
    r"(?i)(api[_\-]?key|secret[_\-]?key|password|passwd|auth[_\-]?token|"
    r"access[_\-]?token|private[_\-]?key|client[_\-]?secret|db[_\-]?pass|"
    r"database[_\-]?pass|aws[_\-]?secret|stripe[_\-]?key|sendgrid[_\-]?key|"
    r"twilio[_\-]?token|jwt[_\-]?secret|signing[_\-]?key|encryption[_\-]?key)"
)

# Value patterns that look like real secrets
_SECRET_VALUE_RE = re.compile(
    r"(?i)("
    r"[A-Za-z0-9+/]{32,}={0,2}"       # base64-like long strings
    r"|[a-f0-9]{32,}"                   # hex strings (MD5, SHA1, etc.)
    r"|sk-[a-zA-Z0-9]{20,}"            # OpenAI-style keys
    r"|ghp_[a-zA-Z0-9]{36}"            # GitHub personal access tokens
    r"|AKIA[0-9A-Z]{16}"               # AWS access key IDs
    r"|xox[baprs]-[0-9a-zA-Z-]+"      # Slack tokens
    r")"
)

_PLACEHOLDER_RE = re.compile(
    r"(?i)(placeholder|example|your[-_]|<[^>]+>|xxx|todo|changeme|change[-_]me|"
    r"insert[-_]here|replace[-_]me|dummy|fake|test|sample|none|empty|"
    r"[-_]here$|^$)"
)


class SecretsRule:
    metadata = _METADATA

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        source_lines = source.splitlines()

        seen_lines: set[int] = set()

        for node in ast.walk(tree):
            # Check plain assignments: api_key = "abc123..."
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    name = None
                    if isinstance(target, ast.Name):
                        name = target.id
                    elif isinstance(target, ast.Attribute):
                        name = target.attr
                    if name and _SECRET_NAME_RE.search(name):
                        if isinstance(node.value, ast.Constant) and isinstance(
                            node.value.value, str
                        ):
                            val = node.value.value
                            if val and not _PLACEHOLDER_RE.search(val) and len(val) >= 8:
                                line_no = getattr(node, "lineno", 0)
                                seen_lines.add(line_no)
                                findings.append(
                                    make_finding(
                                        node=node,
                                        metadata=_METADATA,
                                        message=(
                                            f"Hardcoded secret in variable '{name}'. "
                                            "Use environment variables instead."
                                        ),
                                        path=path,
                                        source_lines=source_lines,
                                        fix_suggestion=(
                                            f"Replace with: {name} = os.environ['{name.upper()}']"
                                        ),
                                    )
                                )

            # Check type-annotated assignments: api_key: str = "abc123..."
            elif isinstance(node, ast.AnnAssign):
                name = None
                if isinstance(node.target, ast.Name):
                    name = node.target.id
                elif isinstance(node.target, ast.Attribute):
                    name = node.target.attr
                if name and _SECRET_NAME_RE.search(name) and node.value is not None:
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        val = node.value.value
                        if val and not _PLACEHOLDER_RE.search(val) and len(val) >= 8:
                            line_no = getattr(node, "lineno", 0)
                            seen_lines.add(line_no)
                            findings.append(
                                make_finding(
                                    node=node,
                                    metadata=_METADATA,
                                    message=(
                                        f"Hardcoded secret in annotated variable '{name}'. "
                                        "Use environment variables instead."
                                    ),
                                    path=path,
                                    source_lines=source_lines,
                                    fix_suggestion=(
                                        f"Replace with: {name} = os.environ['{name.upper()}']"
                                    ),
                                )
                            )

            # Check keyword arguments: password="hardcoded"
            elif isinstance(node, ast.keyword):
                if node.arg and _SECRET_NAME_RE.search(node.arg):
                    if isinstance(node.value, ast.Constant) and isinstance(
                        node.value.value, str
                    ):
                        val = node.value.value
                        if val and not _PLACEHOLDER_RE.search(val) and len(val) >= 8:
                            findings.append(
                                make_finding(
                                    node=node.value,
                                    metadata=_METADATA,
                                    message=(
                                        f"Hardcoded secret in keyword argument '{node.arg}'. "
                                        "Use environment variables instead."
                                    ),
                                    path=path,
                                    source_lines=source_lines,
                                    fix_suggestion=(
                                        f"Replace with: {node.arg}=os.environ['{node.arg.upper()}']"
                                    ),
                                )
                            )

            # Check high-confidence value patterns regardless of variable name
            # e.g. config = "sk-abc123..." or token = "ghp_xyz..."
            elif isinstance(node, ast.Assign) if False else False:
                pass  # unreachable — handled above; kept to avoid removing the block accidentally

        # Value-pattern fallback: catch secrets by value shape when variable name is not a match.
        # Uses line-level scan to avoid duplicating AST-found findings.
        for i, line in enumerate(source_lines, start=1):
            if i in seen_lines:
                continue
            if _SECRET_VALUE_RE.search(line) and re.search(r"=\s*['\"]", line):
                findings.append(Finding(
                    rule_id=_METADATA.id,
                    severity=Severity.HIGH,  # Lower confidence than name-match → HIGH not CRITICAL
                    message="String value matches a known secret pattern (API key / token format).",
                    location=Location(path=path, line=i),
                    snippet=line.rstrip(),
                    fix_suggestion="Verify this is not a real credential. Use environment variables for secrets.",
                ))

        return findings
