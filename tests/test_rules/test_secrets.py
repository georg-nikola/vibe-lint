from __future__ import annotations
from pathlib import Path
from tests.conftest import check_rule
from vibe_lint.rules.secrets import SecretsRule
from vibe_lint.models import Severity


rule = SecretsRule()


class TestSecretsRule:
    def test_detects_hardcoded_api_key(self):
        source = 'api_key = "sk-abcdefghijklmnopqrstuvwxyz123456"\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1
        assert findings[0].rule_id == "VL001"
        assert findings[0].severity == Severity.CRITICAL

    def test_detects_hardcoded_password(self):
        source = 'password = "superSecretPassword123"\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_detects_hardcoded_secret_key(self):
        source = 'SECRET_KEY = "my-very-secret-key-that-is-long"\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_detects_hardcoded_auth_token(self):
        source = 'auth_token = "Bearer abcdefghijklmnopqrstuvwxyz"\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_ignores_placeholder_values(self):
        source = 'api_key = "your-api-key-here"\n'
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_ignores_empty_string(self):
        source = 'password = ""\n'
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_ignores_short_values(self):
        source = 'password = "abc"\n'
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_ignores_env_var_lookup(self):
        source = 'api_key = os.environ["API_KEY"]\n'
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_detects_keyword_arg_secret(self):
        source = 'connect(password="hardcodedpass123")\n'
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_fix_suggestion_mentions_env(self):
        source = 'api_key = "realkey12345678901234567890"\n'
        findings = check_rule(rule, source)
        assert findings
        assert "environ" in findings[0].fix_suggestion.lower() or "env" in findings[0].fix_suggestion.lower()

    def test_includes_snippet(self):
        source = 'api_key = "realkey12345678901234567890"\n'
        findings = check_rule(rule, source)
        assert findings
        assert findings[0].snippet != ""
