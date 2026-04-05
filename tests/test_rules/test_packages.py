from __future__ import annotations
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch
from tests.conftest import check_rule
from vibe_lint.rules.packages import PackagesRule
from vibe_lint.pypi import PyPIChecker, PackageStatus
from vibe_lint.models import Severity


class TestPackagesRule:
    def _make_checker(self, status: PackageStatus) -> PyPIChecker:
        checker = MagicMock(spec=PyPIChecker)
        checker.exists.return_value = status
        return checker

    def test_skips_stdlib_imports(self):
        checker = self._make_checker(PackageStatus.NOT_FOUND)
        rule = PackagesRule(checker=checker)
        source = "import os\nimport sys\nimport json\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0
        checker.exists.assert_not_called()

    def test_detects_nonexistent_package(self):
        checker = self._make_checker(PackageStatus.NOT_FOUND)
        rule = PackagesRule(checker=checker)
        source = "import totally_fake_package_xyz\n"
        findings = check_rule(rule, source)
        assert len(findings) == 1
        assert findings[0].rule_id == "VL002"
        assert findings[0].severity == Severity.HIGH

    def test_no_finding_for_existing_package(self):
        checker = self._make_checker(PackageStatus.EXISTS)
        rule = PackagesRule(checker=checker)
        source = "import requests\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_no_finding_when_unknown(self):
        checker = self._make_checker(PackageStatus.UNKNOWN)
        rule = PackagesRule(checker=checker)
        source = "import some_package\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_offline_mode_skips_all_checks(self):
        rule = PackagesRule(offline=True)
        source = "import totally_fake_package_xyz\n"
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_handles_from_import(self):
        checker = self._make_checker(PackageStatus.NOT_FOUND)
        rule = PackagesRule(checker=checker)
        source = "from fake_pkg import something\n"
        findings = check_rule(rule, source)
        assert len(findings) == 1

    def test_deduplicates_packages(self):
        checker = self._make_checker(PackageStatus.NOT_FOUND)
        rule = PackagesRule(checker=checker)
        source = "import fake_pkg\nimport fake_pkg\n"
        findings = check_rule(rule, source)
        assert len(findings) == 1  # deduped

    def test_extracts_top_level_package_name(self):
        checker = self._make_checker(PackageStatus.EXISTS)
        rule = PackagesRule(checker=checker)
        source = "import requests.adapters\n"
        findings = check_rule(rule, source)
        # Should check "requests", not "requests.adapters"
        checker.exists.assert_called_with("requests")
