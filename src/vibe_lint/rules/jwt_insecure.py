from __future__ import annotations
import ast
from pathlib import Path
from .base import RuleMetadata, make_finding
from ..models import Finding, Severity

_METADATA_NO_ALG = RuleMetadata(
    id="VL004",
    name="jwt-missing-algorithm",
    description="Detects JWT decode calls missing the algorithms parameter.",
    default_severity=Severity.HIGH,
    category="authentication",
)

_METADATA_NO_VERIFY = RuleMetadata(
    id="VL004b",
    name="jwt-verify-disabled",
    description="Detects JWT decode calls with verification disabled (options={'verify_signature': False}).",
    default_severity=Severity.CRITICAL,
    category="authentication",
)


def _is_false_like(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        return node.value is False or node.value == 0
    return False


def _dict_has_verify_false(node: ast.Dict) -> bool:
    """Check if a dict literal has any verify_* key set to False."""
    for key, val in zip(node.keys, node.values):
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            k = key.value.lower()
            if "verify" in k and _is_false_like(val):
                return True
    return False


class JWTInsecureRule:
    metadata = _METADATA_NO_ALG

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        source_lines = source.splitlines()

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            func = node.func
            func_name = ""
            if isinstance(func, ast.Attribute):
                func_name = func.attr
            elif isinstance(func, ast.Name):
                func_name = func.id

            if func_name != "decode":
                continue

            # Check for options={'verify_signature': False} or verify=False
            kwarg_keys = {kw.arg for kw in node.keywords}

            # Check options dict for verify_signature=False
            for kw in node.keywords:
                if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                    if _dict_has_verify_false(kw.value):
                        findings.append(
                            make_finding(
                                node=node,
                                metadata=_METADATA_NO_VERIFY,
                                message=(
                                    "JWT decode called with signature verification disabled. "
                                    "This bypasses all JWT security guarantees."
                                ),
                                path=path,
                                source_lines=source_lines,
                                fix_suggestion=(
                                    "Remove options={'verify_signature': False}. "
                                    "Always verify JWT signatures."
                                ),
                            )
                        )

            # Check for missing algorithms parameter — but skip if verify is already disabled
            # (that finding is more severe and covers the same node)
            verify_disabled = any(
                kw.arg == "options" and isinstance(kw.value, ast.Dict) and _dict_has_verify_false(kw.value)
                for kw in node.keywords
            )
            has_algorithms = "algorithms" in kwarg_keys
            if not has_algorithms and not verify_disabled:
                # Also check positional args - algorithms is typically 3rd positional arg
                # jwt.decode(token, secret, algorithms=[...])
                if len(node.args) < 3:
                    findings.append(
                        make_finding(
                            node=node,
                            metadata=_METADATA_NO_ALG,
                            message=(
                                "JWT decode called without specifying 'algorithms' parameter. "
                                "This may allow algorithm confusion attacks (e.g., 'none' algorithm)."
                            ),
                            path=path,
                            source_lines=source_lines,
                            fix_suggestion=(
                                "Specify algorithms explicitly: "
                                "jwt.decode(token, secret, algorithms=['HS256'])"
                            ),
                        )
                    )

        return findings
