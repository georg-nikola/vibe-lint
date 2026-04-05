from __future__ import annotations
import ast
from pathlib import Path
from .base import RuleMetadata, make_finding
from ..models import Finding, Severity

_METADATA = RuleMetadata(
    id="VL005",
    name="debug-flags",
    description="Detects debug flags left enabled (DEBUG=True, app.run(debug=True), etc.).",
    default_severity=Severity.MEDIUM,
    category="configuration",
)

# Variable names that enable debug mode
_DEBUG_VAR_NAMES = {
    "debug", "DEBUG", "DEBUG_MODE", "debug_mode",
    "FLASK_DEBUG", "DJANGO_DEBUG", "TESTING",
}


def _is_true_like(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        return node.value is True or node.value == 1
    return False


class DebugFlagsRule:
    metadata = _METADATA

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        source_lines = source.splitlines()

        for node in ast.walk(tree):
            # Check: DEBUG = True
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in _DEBUG_VAR_NAMES:
                        if _is_true_like(node.value):
                            findings.append(
                                make_finding(
                                    node=node,
                                    metadata=_METADATA,
                                    message=(
                                        f"Debug flag '{target.id}' is set to True. "
                                        "Do not enable debug mode in production."
                                    ),
                                    path=path,
                                    source_lines=source_lines,
                                    fix_suggestion=(
                                        f"Set {target.id} = False or load from environment: "
                                        f"{target.id} = os.environ.get('{target.id.upper()}', 'false').lower() == 'true'"
                                    ),
                                )
                            )

            # Check: app.run(debug=True) or similar
            elif isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "debug" and _is_true_like(kw.value):
                        findings.append(
                            make_finding(
                                node=node,
                                metadata=_METADATA,
                                message=(
                                    "debug=True passed to a function call. "
                                    "Ensure debug mode is disabled in production."
                                ),
                                path=path,
                                source_lines=source_lines,
                                fix_suggestion=(
                                    "Use debug=False or load from environment: "
                                    "debug=os.environ.get('DEBUG', 'false').lower() == 'true'"
                                ),
                            )
                        )

        return findings
