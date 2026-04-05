from __future__ import annotations
from tests.conftest import check_rule
from vibe_lint.rules.exceptions import BareExceptionRule
from vibe_lint.models import Severity


rule = BareExceptionRule()


class TestBareExceptionRule:
    def test_detects_bare_except_pass(self):
        source = "try:\n    foo()\nexcept:\n    pass\n"
        findings = check_rule(rule, source)
        assert len(findings) >= 1
        assert findings[0].rule_id == "VL006"

    def test_detects_broad_exception_pass(self):
        source = "try:\n    foo()\nexcept Exception:\n    pass\n"
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_detects_base_exception_pass(self):
        source = "try:\n    foo()\nexcept BaseException:\n    pass\n"
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_no_finding_with_logging(self):
        source = "try:\n    foo()\nexcept Exception as e:\n    logger.error('err', exc_info=e)\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_no_finding_with_specific_exception(self):
        source = "try:\n    foo()\nexcept ValueError:\n    pass\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_no_finding_with_reraise(self):
        source = "try:\n    foo()\nexcept Exception:\n    raise\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_severity_is_medium(self):
        source = "try:\n    foo()\nexcept:\n    pass\n"
        findings = check_rule(rule, source)
        assert findings[0].severity == Severity.MEDIUM

    def test_fix_suggestion_present(self):
        source = "try:\n    foo()\nexcept:\n    pass\n"
        findings = check_rule(rule, source)
        assert findings[0].fix_suggestion != ""
