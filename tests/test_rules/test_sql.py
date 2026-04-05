from __future__ import annotations
from tests.conftest import check_rule
from vibe_lint.rules.sql import SQLInjectionRule
from vibe_lint.models import Severity


rule = SQLInjectionRule()


class TestSQLInjectionRule:
    def test_detects_string_concat_in_execute(self):
        source = 'cursor.execute("SELECT * FROM users WHERE id = " + user_id)\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1
        assert findings[0].rule_id == "VL003"

    def test_detects_fstring_in_execute(self):
        source = 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_no_finding_for_parameterized_query(self):
        source = 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n'
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_no_finding_for_static_query(self):
        source = 'cursor.execute("SELECT * FROM users")\n'
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_detects_fstring_assignment(self):
        source = 'query = f"DELETE FROM users WHERE id = {user_id}"\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_detects_concat_assignment(self):
        source = 'query = "INSERT INTO logs VALUES (" + value + ")"\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_detects_raw_method(self):
        source = 'User.objects.raw("SELECT * FROM users WHERE id = " + uid)\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_no_finding_for_non_sql_fstring(self):
        source = 'msg = f"Hello {name}"\n'
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_fix_suggestion_present(self):
        source = 'cursor.execute("SELECT * FROM users WHERE id = " + uid)\n'
        findings = check_rule(rule, source)
        assert findings
        assert findings[0].fix_suggestion != ""
