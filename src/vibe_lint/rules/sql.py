from __future__ import annotations
import ast
import re
from pathlib import Path
from .base import RuleMetadata, make_finding
from ..models import Finding, Severity

_METADATA = RuleMetadata(
    id="VL003",
    name="sql-injection",
    description="Detects SQL queries built via string concatenation or f-strings (SQL injection risk).",
    default_severity=Severity.HIGH,
    category="injection",
)

_SQL_KEYWORDS_RE = re.compile(
    r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|EXECUTE|UNION)\b"
)


def _is_sql_string(value: str) -> bool:
    return bool(_SQL_KEYWORDS_RE.search(value))


def _node_contains_variable(node: ast.expr) -> bool:
    """Return True if the node contains any non-constant (variable) part."""
    if isinstance(node, ast.Name):
        return True
    if isinstance(node, ast.Attribute):
        return True
    if isinstance(node, ast.Subscript):
        return True
    if isinstance(node, ast.BinOp):
        return _node_contains_variable(node.left) or _node_contains_variable(node.right)
    if isinstance(node, ast.JoinedStr):  # f-string
        for val in node.values:
            if isinstance(val, ast.FormattedValue):
                return True
    if isinstance(node, ast.Call):
        func = node.func
        # "SELECT...".format(var) — any args mean variable interpolation
        if isinstance(func, ast.Attribute) and func.attr == "format":
            return bool(node.args or node.keywords)
    return False


def _extract_string_parts(node: ast.expr) -> str:
    """Extract static string content from a node for SQL keyword detection."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _extract_string_parts(node.left) + _extract_string_parts(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        # "SELECT ... %s" % value — left side is the SQL template
        return _extract_string_parts(node.left)
    if isinstance(node, ast.JoinedStr):
        parts = []
        for val in node.values:
            if isinstance(val, ast.Constant):
                parts.append(str(val.value))
        return " ".join(parts)
    if isinstance(node, ast.Call):
        func = node.func
        # "SELECT...".format(var) — extract from the template string
        if isinstance(func, ast.Attribute) and func.attr == "format":
            return _extract_string_parts(func.value)
    return ""


class SQLInjectionRule:
    metadata = _METADATA

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        source_lines = source.splitlines()

        for node in ast.walk(tree):
            # Check calls like cursor.execute(...)
            if isinstance(node, ast.Call):
                func = node.func
                func_name = ""
                if isinstance(func, ast.Attribute):
                    func_name = func.attr
                elif isinstance(func, ast.Name):
                    func_name = func.id

                if func_name in ("execute", "executemany", "raw", "query"):
                    if node.args:
                        arg = node.args[0]
                        static_text = _extract_string_parts(arg)
                        if _is_sql_string(static_text) and _node_contains_variable(arg):
                            findings.append(
                                make_finding(
                                    node=node,
                                    metadata=_METADATA,
                                    message=(
                                        "SQL query built with string concatenation or f-string. "
                                        "Use parameterized queries to prevent SQL injection."
                                    ),
                                    path=path,
                                    source_lines=source_lines,
                                    fix_suggestion=(
                                        "Use parameterized queries: cursor.execute(query, (param,)) "
                                        "or ORM methods instead of string building."
                                    ),
                                )
                            )

            # Check assignments where a variable is assigned a concatenated SQL string
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value if isinstance(node, ast.Assign) else node.value
                if value is None:
                    continue
                static_text = _extract_string_parts(value)
                if _is_sql_string(static_text) and _node_contains_variable(value):
                    findings.append(
                        make_finding(
                            node=node,
                            metadata=_METADATA,
                            message=(
                                "SQL query string built via concatenation. "
                                "This pattern is prone to SQL injection."
                            ),
                            path=path,
                            source_lines=source_lines,
                            fix_suggestion=(
                                "Build SQL queries with parameterized placeholders (?, %s, or :name) "
                                "and pass values separately."
                            ),
                        )
                    )

        return findings
