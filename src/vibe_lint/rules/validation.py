from __future__ import annotations
import ast
from pathlib import Path
from .base import RuleMetadata, make_finding
from ..models import Finding, Severity

_METADATA = RuleMetadata(
    id="VL007",
    name="missing-input-validation",
    description=(
        "Heuristically detects route handlers that use request data directly without "
        "apparent validation (no schema validation, no explicit checks)."
    ),
    default_severity=Severity.MEDIUM,
    category="validation",
)

# Decorator names that mark route handlers
_ROUTE_DECORATORS = {
    "route", "get", "post", "put", "patch", "delete",
    "api_view", "action",
}

# Names that suggest validation is happening
_VALIDATION_NAMES = {
    "validate", "schema", "Schema", "serializer", "Serializer",
    "validator", "Validator", "parse", "pydantic", "BaseModel",
    "TypeAdapter", "model_validate", "parse_obj", "from_orm",
    "marshmallow", "cerberus", "voluptuous", "jsonschema",
    "form", "Form", "clean", "is_valid",
}

# Names that suggest raw request data usage
_RAW_REQUEST_ATTRS = {
    "json", "data", "form", "args", "params", "body", "get_json",
    "POST", "GET", "FILES",
}


def _has_validation(body: list[ast.stmt]) -> bool:
    """Check if the function body contains any validation-related calls."""
    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(node, ast.Name) and node.id in _VALIDATION_NAMES:
            return True
        if isinstance(node, ast.Attribute) and node.attr in _VALIDATION_NAMES:
            return True
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in _VALIDATION_NAMES:
                return True
            if isinstance(func, ast.Attribute) and func.attr in _VALIDATION_NAMES:
                return True
    return False


def _uses_request_data(body: list[ast.stmt]) -> bool:
    """Check if the function body accesses raw request data."""
    for node in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(node, ast.Attribute):
            if node.attr in _RAW_REQUEST_ATTRS:
                return True
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in _RAW_REQUEST_ATTRS:
                return True
    return False


def _get_decorator_name(dec: ast.expr) -> str:
    if isinstance(dec, ast.Name):
        return dec.id
    if isinstance(dec, ast.Attribute):
        return dec.attr
    if isinstance(dec, ast.Call):
        return _get_decorator_name(dec.func)
    return ""


def _is_route_handler(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in func.decorator_list:
        name = _get_decorator_name(dec)
        if name in _ROUTE_DECORATORS:
            return True
    return False


class MissingValidationRule:
    metadata = _METADATA

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        source_lines = source.splitlines()

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            if not _is_route_handler(node):
                continue

            if _uses_request_data(node.body) and not _has_validation(node.body):
                findings.append(
                    make_finding(
                        node=node,
                        metadata=_METADATA,
                        message=(
                            f"Route handler '{node.name}' uses request data without apparent "
                            "input validation. Raw input could lead to injection or logic errors."
                        ),
                        path=path,
                        source_lines=source_lines,
                        fix_suggestion=(
                            "Validate request data using Pydantic, Marshmallow, or similar: "
                            "data = MySchema(**request.json())"
                        ),
                    )
                )

        return findings
