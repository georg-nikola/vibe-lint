from __future__ import annotations
import ast
from pathlib import Path
from .base import RuleMetadata, make_finding
from ..models import Finding, Severity

_METADATA = RuleMetadata(
    id="VL009",
    name="missing-rate-limiting",
    description=(
        "Detects authentication/login route handlers that lack rate limiting decorators, "
        "making them vulnerable to brute-force attacks."
    ),
    default_severity=Severity.HIGH,
    category="authentication",
)

# Names that suggest authentication endpoints
_AUTH_ENDPOINT_PATTERNS = {
    "login", "signin", "sign_in", "authenticate", "auth",
    "token", "register", "signup", "sign_up", "forgot_password",
    "reset_password", "change_password", "verify_otp", "verify_2fa",
}

# Decorator names that suggest rate limiting is applied
_RATE_LIMIT_DECORATORS = {
    "limit", "rate_limit", "ratelimit", "throttle", "limiter",
    "RateLimit", "Throttle", "slow_down", "slowDown",
}

# Route decorator names
_ROUTE_DECORATORS = {
    "route", "get", "post", "put", "patch", "delete",
    "api_view", "action",
}


def _get_decorator_names(func: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names: set[str] = set()
    for dec in func.decorator_list:
        if isinstance(dec, ast.Name):
            names.add(dec.id)
        elif isinstance(dec, ast.Attribute):
            names.add(dec.attr)
        elif isinstance(dec, ast.Call):
            inner = dec.func
            if isinstance(inner, ast.Name):
                names.add(inner.id)
            elif isinstance(inner, ast.Attribute):
                names.add(inner.attr)
    return names


def _is_auth_endpoint(name: str) -> bool:
    name_lower = name.lower()
    return any(pattern in name_lower for pattern in _AUTH_ENDPOINT_PATTERNS)


class MissingRateLimitingRule:
    metadata = _METADATA

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        source_lines = source.splitlines()

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            if not _is_auth_endpoint(node.name):
                continue

            dec_names = _get_decorator_names(node)

            # Must have a route decorator to be a route handler
            is_route = bool(dec_names & _ROUTE_DECORATORS)
            if not is_route:
                continue

            # Check if any rate limiting decorator is present
            has_rate_limit = bool(dec_names & _RATE_LIMIT_DECORATORS)
            if not has_rate_limit:
                findings.append(
                    make_finding(
                        node=node,
                        metadata=_METADATA,
                        message=(
                            f"Authentication endpoint '{node.name}' has no rate limiting decorator. "
                            "This endpoint may be vulnerable to brute-force attacks."
                        ),
                        path=path,
                        source_lines=source_lines,
                        fix_suggestion=(
                            "Add rate limiting using flask-limiter, slowapi, or similar: "
                            "@limiter.limit('10/minute')"
                        ),
                    )
                )

        return findings
