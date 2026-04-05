from __future__ import annotations
from tests.conftest import check_rule
from vibe_lint.rules.rate_limiting import MissingRateLimitingRule
from vibe_lint.models import Severity


rule = MissingRateLimitingRule()


class TestMissingRateLimitingRule:
    def test_detects_login_without_rate_limit(self):
        source = (
            "@app.post('/login')\n"
            "async def login():\n"
            "    return {}\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) >= 1
        assert findings[0].rule_id == "VL009"

    def test_no_finding_with_rate_limit_decorator(self):
        source = (
            "@app.post('/login')\n"
            "@limiter.limit('10/minute')\n"
            "async def login():\n"
            "    return {}\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_detects_register_without_rate_limit(self):
        source = (
            "@app.post('/register')\n"
            "async def register():\n"
            "    return {}\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_detects_forgot_password_without_rate_limit(self):
        source = (
            "@app.post('/forgot_password')\n"
            "async def forgot_password():\n"
            "    return {}\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_no_finding_for_non_auth_route(self):
        source = (
            "@app.get('/products')\n"
            "async def list_products():\n"
            "    return []\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_no_finding_for_non_route_function(self):
        source = (
            "def login_user(username, password):\n"
            "    return {}\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_severity_is_high(self):
        source = (
            "@app.post('/login')\n"
            "async def login():\n"
            "    return {}\n"
        )
        findings = check_rule(rule, source)
        assert findings[0].severity == Severity.HIGH

    def test_fix_suggestion_present(self):
        source = (
            "@app.post('/login')\n"
            "async def login():\n"
            "    return {}\n"
        )
        findings = check_rule(rule, source)
        assert findings[0].fix_suggestion != ""

    def test_no_finding_with_throttle_decorator(self):
        source = (
            "@app.post('/login')\n"
            "@throttle\n"
            "async def login():\n"
            "    return {}\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) == 0
