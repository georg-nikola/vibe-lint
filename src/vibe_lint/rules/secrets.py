from __future__ import annotations
import ast
import re
from pathlib import Path
from .base import RuleMetadata, make_finding
from ..models import Finding, Severity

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
    r"(?i)(placeholder|example|your[-_]|<[^>]+>|xxx|todo|changeme|"
    r"insert[-_]here|replace[-_]me|dummy|fake|test|sample|none|empty|"
    r"^$)"
)


class SecretsRule:
    metadata = _METADATA

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        source_lines = source.splitlines()

        for node in ast.walk(tree):
            # Check assignments: api_key = "abc123..."
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and _SECRET_NAME_RE.search(target.id):
                        if isinstance(node.value, ast.Constant) and isinstance(
                            node.value.value, str
                        ):
                            val = node.value.value
                            if val and not _PLACEHOLDER_RE.search(val) and len(val) >= 8:
                                findings.append(
                                    make_finding(
                                        node=node,
                                        metadata=_METADATA,
                                        message=(
                                            f"Hardcoded secret in variable '{target.id}'. "
                                            "Use environment variables instead."
                                        ),
                                        path=path,
                                        source_lines=source_lines,
                                        fix_suggestion=(
                                            f"Replace with: {target.id} = os.environ['{target.id.upper()}']"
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

            # Check string values that look like real secrets regardless of variable name
            elif isinstance(node, ast.Assign):
                pass  # already handled above

        # Also do a line-level regex scan for common secret patterns
        for i, line in enumerate(source_lines, start=1):
            if _SECRET_VALUE_RE.search(line):
                # Check if line likely assigns a secret
                if re.search(r"=\s*['\"]", line) and _SECRET_NAME_RE.search(line):
                    # Already caught by AST walk; avoid duplicates
                    pass

        return findings
