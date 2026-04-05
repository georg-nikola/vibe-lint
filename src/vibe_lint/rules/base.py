from __future__ import annotations
import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable
from ..models import Finding, Location, Severity


@dataclass(frozen=True)
class RuleMetadata:
    id: str
    name: str
    description: str
    default_severity: Severity
    category: str


@runtime_checkable
class Rule(Protocol):
    metadata: RuleMetadata

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]: ...


def make_finding(
    node: ast.AST,
    metadata: RuleMetadata,
    message: str,
    path: Path,
    source_lines: list[str],
    severity: Severity | None = None,
    fix_suggestion: str = "",
) -> Finding:
    line = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0)
    snippet = source_lines[line - 1].rstrip() if 0 < line <= len(source_lines) else ""
    return Finding(
        rule_id=metadata.id,
        severity=severity or metadata.default_severity,
        message=message,
        location=Location(path=path, line=line, column=col),
        snippet=snippet,
        fix_suggestion=fix_suggestion,
    )
