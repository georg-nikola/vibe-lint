from __future__ import annotations
import ast
from pathlib import Path
from .base import RuleMetadata, make_finding
from ..models import Finding, Severity

_METADATA = RuleMetadata(
    id="VL008",
    name="insecure-cors",
    description="Detects insecure CORS configuration with allow_origins=['*'] or similar wildcards.",
    default_severity=Severity.HIGH,
    category="configuration",
)

# Function/class names related to CORS configuration
_CORS_FUNC_NAMES = {
    "CORSMiddleware", "CORS", "cors", "add_middleware",
    "cross_origin", "after_request",
}

# Keyword arguments that control CORS origins
_ORIGIN_KWARGS = {
    "allow_origins", "origins", "resources", "Access-Control-Allow-Origin",
}


def _is_wildcard(node: ast.expr) -> bool:
    """Check if a node represents a wildcard CORS value."""
    if isinstance(node, ast.Constant) and node.value == "*":
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and elt.value == "*":
                return True
    return False


class InsecureCORSRule:
    metadata = _METADATA

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        source_lines = source.splitlines()

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            func = node.func
            func_name = ""
            if isinstance(func, ast.Name):
                func_name = func.id
            elif isinstance(func, ast.Attribute):
                func_name = func.attr

            if func_name not in _CORS_FUNC_NAMES:
                continue

            for kw in node.keywords:
                if kw.arg in _ORIGIN_KWARGS and _is_wildcard(kw.value):
                    findings.append(
                        make_finding(
                            node=node,
                            metadata=_METADATA,
                            message=(
                                f"CORS configured with wildcard origin ('*') in '{func_name}'. "
                                "This allows any origin to make cross-origin requests."
                            ),
                            path=path,
                            source_lines=source_lines,
                            fix_suggestion=(
                                "Restrict CORS to specific trusted origins: "
                                "allow_origins=['https://yourdomain.com']"
                            ),
                        )
                    )

        return findings
