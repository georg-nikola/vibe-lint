from __future__ import annotations
import json
from pathlib import Path
from vibe_lint.reporters.json_reporter import JSONReporter
from vibe_lint.models import ScanResult, Finding, Severity, Location


def make_result(n_findings=0):
    findings = tuple(
        Finding(
            rule_id=f"VL00{i}",
            severity=Severity.HIGH,
            message="test",
            location=Location(path=Path("test.py"), line=i + 1),
        )
        for i in range(n_findings)
    )
    return ScanResult(findings=findings, scanned_files=1, duration_ms=10.0)


class TestJSONReporter:
    def test_empty_output_valid_json(self):
        reporter = JSONReporter()
        result = make_result(0)
        output = reporter.report(result)
        data = json.loads(output)
        assert data["total_findings"] == 0
        assert data["findings"] == []

    def test_includes_all_findings(self):
        reporter = JSONReporter()
        result = make_result(3)
        output = reporter.report(result)
        data = json.loads(output)
        assert data["total_findings"] == 3
        assert len(data["findings"]) == 3

    def test_finding_has_required_fields(self):
        reporter = JSONReporter()
        result = make_result(1)
        output = reporter.report(result)
        data = json.loads(output)
        finding = data["findings"][0]
        assert "rule_id" in finding
        assert "severity" in finding
        assert "message" in finding
        assert "location" in finding

    def test_scanned_files_included(self):
        reporter = JSONReporter()
        result = make_result(0)
        output = reporter.report(result)
        data = json.loads(output)
        assert data["scanned_files"] == 1

    def test_duration_included(self):
        reporter = JSONReporter()
        result = make_result(0)
        output = reporter.report(result)
        data = json.loads(output)
        assert "duration_ms" in data
