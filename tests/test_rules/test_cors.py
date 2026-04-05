from __future__ import annotations
from tests.conftest import check_rule
from vibe_lint.rules.cors import InsecureCORSRule
from vibe_lint.models import Severity


rule = InsecureCORSRule()


class TestInsecureCORSRule:
    def test_detects_allow_origins_wildcard(self):
        source = 'app.add_middleware(CORSMiddleware, allow_origins=["*"])\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1
        assert findings[0].rule_id == "VL008"

    def test_detects_cors_middleware_wildcard(self):
        source = 'CORSMiddleware(allow_origins=["*"])\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_no_finding_with_specific_origins(self):
        source = 'CORSMiddleware(allow_origins=["https://example.com"])\n'
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_detects_string_wildcard(self):
        source = 'CORS(origins="*")\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_no_finding_for_unrelated_calls(self):
        source = 'some_func(allow_origins=["https://example.com"])\n'
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_severity_is_high(self):
        source = 'CORSMiddleware(allow_origins=["*"])\n'
        findings = check_rule(rule, source)
        assert findings[0].severity == Severity.HIGH

    def test_fix_suggestion_present(self):
        source = 'CORSMiddleware(allow_origins=["*"])\n'
        findings = check_rule(rule, source)
        assert findings[0].fix_suggestion != ""

    def test_detects_wildcard_in_list_with_others(self):
        source = 'CORSMiddleware(allow_origins=["https://example.com", "*"])\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1
