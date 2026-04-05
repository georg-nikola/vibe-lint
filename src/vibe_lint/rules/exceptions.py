from __future__ import annotations
import ast
from pathlib import Path
from .base import RuleMetadata, make_finding
from ..models import Finding, Severity

_METADATA = RuleMetadata(
    id="VL006",
    name="bare-exception-suppression",
    description=(
        "Detects bare except clauses or exception handlers that silently suppress errors "
        "(pass or only a comment)."
    ),
    default_severity=Severity.MEDIUM,
    category="error-handling",
)


def _is_suppressed_body(body: list[ast.stmt]) -> bool:
    """Return True if the exception handler body is just pass (silent suppression)."""
    for stmt in body:
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            # String constant used as docstring / comment
            continue
        return False
    return True


class BareExceptionRule:
    metadata = _METADATA

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        source_lines = source.splitlines()

        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue

            for handler in node.handlers:
                is_bare = handler.type is None  # bare except:
                is_broad = (
                    isinstance(handler.type, ast.Name)
                    and handler.type.id in ("Exception", "BaseException")
                )

                if is_bare and _is_suppressed_body(handler.body):
                    findings.append(
                        make_finding(
                            node=handler,
                            metadata=_METADATA,
                            message=(
                                "Bare 'except:' clause silently suppresses all exceptions. "
                                "This hides bugs and makes debugging difficult."
                            ),
                            path=path,
                            source_lines=source_lines,
                            fix_suggestion=(
                                "Catch specific exceptions and log or re-raise: "
                                "except ValueError as e: logger.error('...', exc_info=e)"
                            ),
                        )
                    )
                elif is_broad and _is_suppressed_body(handler.body):
                    findings.append(
                        make_finding(
                            node=handler,
                            metadata=_METADATA,
                            message=(
                                f"Broad 'except {handler.type.id}:' silently suppresses exceptions. "
                                "Errors are swallowed without logging."
                            ),
                            path=path,
                            source_lines=source_lines,
                            fix_suggestion=(
                                "Log or re-raise the exception: "
                                "except Exception as e: logger.error('Unexpected error', exc_info=e); raise"
                            ),
                        )
                    )

        return findings
