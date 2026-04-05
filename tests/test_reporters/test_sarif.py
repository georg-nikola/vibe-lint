from __future__ import annotations
import json
from pathlib import Path
from vibe_lint.reporters.sarif import SARIFReporter
from vibe_lint.models import ScanResult, Finding, Severity, Location


def make_result(n_findings=0):
    findings = tuple(
        Finding(
            rule_id=f"VL00{i}",
            severity=Severity.HIGH,
            message="test",
            location=Location(path=Path("test.py"), line=i + 1),
            fix_suggestion="Fix it." if i % 2 == 0 else "",
        )
        for i in range(n_findings)
    )
    return ScanResult(findings=findings, scanned_files=1, duration_ms=10.0)


class TestSARIFReporter:
    def test_output_is_valid_json(self):
        reporter = SARIFReporter()
        result = make_result(0)
        output = reporter.report(result)
        data = json.loads(output)
        assert data["version"] == "2.1.0"

    def test_has_correct_schema(self):
        reporter = SARIFReporter()
        result = make_result(0)
        output = reporter.report(result)
        data = json.loads(output)
        assert "$schema" in data

    def test_has_runs(self):
        reporter = SARIFReporter()
        result = make_result(0)
        output = reporter.report(result)
        data = json.loads(output)
        assert len(data["runs"]) == 1

    def test_tool_name_is_vibe_lint(self):
        reporter = SARIFReporter()
        result = make_result(0)
        output = reporter.report(result)
        data = json.loads(output)
        tool = data["runs"][0]["tool"]["driver"]
        assert tool["name"] == "vibe-lint"

    def test_findings_in_results(self):
        reporter = SARIFReporter()
        result = make_result(2)
        output = reporter.report(result)
        data = json.loads(output)
        results = data["runs"][0]["results"]
        assert len(results) == 2

    def test_result_has_location(self):
        reporter = SARIFReporter()
        result = make_result(1)
        output = reporter.report(result)
        data = json.loads(output)
        r = data["runs"][0]["results"][0]
        assert "locations" in r
        loc = r["locations"][0]["physicalLocation"]
        assert loc["region"]["startLine"] == 1

    def test_fix_suggestion_included(self):
        reporter = SARIFReporter()
        result = make_result(1)
        output = reporter.report(result)
        data = json.loads(output)
        r = data["runs"][0]["results"][0]
        assert len(r["fixes"]) > 0

    def test_no_fix_when_no_suggestion(self):
        reporter = SARIFReporter()
        f = Finding(
            rule_id="VL001",
            severity=Severity.HIGH,
            message="test",
            location=Location(path=Path("test.py"), line=1),
            fix_suggestion="",
        )
        result = ScanResult(findings=(f,), scanned_files=1, duration_ms=1.0)
        output = reporter.report(result)
        data = json.loads(output)
        r = data["runs"][0]["results"][0]
        assert r["fixes"] == []
