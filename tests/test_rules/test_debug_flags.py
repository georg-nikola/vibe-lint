from __future__ import annotations
from tests.conftest import check_rule
from vibe_lint.rules.debug_flags import DebugFlagsRule
from vibe_lint.models import Severity


rule = DebugFlagsRule()


class TestDebugFlagsRule:
    def test_detects_debug_true(self):
        source = "DEBUG = True\n"
        findings = check_rule(rule, source)
        assert len(findings) >= 1
        assert findings[0].rule_id == "VL005"

    def test_detects_debug_mode_true(self):
        source = "DEBUG_MODE = True\n"
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_no_finding_debug_false(self):
        source = "DEBUG = False\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_no_finding_env_var(self):
        source = "DEBUG = os.environ.get('DEBUG', 'false') == 'true'\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_detects_app_run_debug_true(self):
        source = "app.run(debug=True)\n"
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_no_finding_app_run_debug_false(self):
        source = "app.run(debug=False)\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_severity_is_medium(self):
        source = "DEBUG = True\n"
        findings = check_rule(rule, source)
        assert findings[0].severity == Severity.MEDIUM

    def test_fix_suggestion_present(self):
        source = "DEBUG = True\n"
        findings = check_rule(rule, source)
        assert findings[0].fix_suggestion != ""
