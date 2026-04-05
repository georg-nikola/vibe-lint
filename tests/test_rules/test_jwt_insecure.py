from __future__ import annotations
from tests.conftest import check_rule
from vibe_lint.rules.jwt_insecure import JWTInsecureRule
from vibe_lint.models import Severity


rule = JWTInsecureRule()


class TestJWTInsecureRule:
    def test_detects_missing_algorithms(self):
        source = 'jwt.decode(token, secret)\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1
        assert any(f.rule_id == "VL004" for f in findings)

    def test_no_finding_with_algorithms(self):
        source = "jwt.decode(token, secret, algorithms=['HS256'])\n"
        findings = check_rule(rule, source)
        assert all(f.rule_id != "VL004" for f in findings)

    def test_detects_verify_false(self):
        source = "jwt.decode(token, options={'verify_signature': False})\n"
        findings = check_rule(rule, source)
        assert any(f.rule_id == "VL004b" for f in findings)

    def test_verify_false_is_critical(self):
        source = "jwt.decode(token, options={'verify_signature': False})\n"
        findings = check_rule(rule, source)
        verify_findings = [f for f in findings if f.rule_id == "VL004b"]
        assert verify_findings
        assert verify_findings[0].severity == Severity.CRITICAL

    def test_detects_verify_exp_false(self):
        source = "jwt.decode(token, options={'verify_exp': False})\n"
        findings = check_rule(rule, source)
        assert any(f.rule_id == "VL004b" for f in findings)

    def test_no_finding_for_non_decode_calls(self):
        source = "jwt.encode(payload, secret, algorithm='HS256')\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_fix_suggestion_present(self):
        source = "jwt.decode(token, secret)\n"
        findings = check_rule(rule, source)
        assert findings
        assert findings[0].fix_suggestion != ""

    def test_positional_algorithms_no_finding(self):
        source = "jwt.decode(token, secret, ['HS256'])\n"
        findings = check_rule(rule, source)
        # 3 positional args means algorithms was provided positionally
        missing = [f for f in findings if f.rule_id == "VL004"]
        assert len(missing) == 0
