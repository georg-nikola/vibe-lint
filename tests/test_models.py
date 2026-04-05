from __future__ import annotations
from pathlib import Path
import pytest
from vibe_lint.models import Severity, Location, Finding, ScanResult


def make_finding(severity=Severity.HIGH, rule_id="VL001"):
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message="test message",
        location=Location(path=Path("test.py"), line=1),
    )


class TestSeverity:
    def test_ordering(self):
        assert Severity.INFO < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL

    def test_str(self):
        assert str(Severity.HIGH) == "HIGH"
        assert str(Severity.CRITICAL) == "CRITICAL"


class TestFinding:
    def test_to_dict(self):
        f = make_finding()
        d = f.to_dict()
        assert d["rule_id"] == "VL001"
        assert d["severity"] == "HIGH"
        assert d["location"]["line"] == 1
        assert "message" in d

    def test_frozen(self):
        f = make_finding()
        with pytest.raises(AttributeError):
            f.severity = Severity.LOW  # type: ignore


class TestScanResult:
    def test_by_severity(self):
        f1 = make_finding(Severity.HIGH)
        f2 = make_finding(Severity.MEDIUM)
        f3 = make_finding(Severity.HIGH, "VL002")
        result = ScanResult(findings=(f1, f2, f3), scanned_files=1, duration_ms=10.0)
        by_sev = result.by_severity
        assert len(by_sev[Severity.HIGH]) == 2
        assert len(by_sev[Severity.MEDIUM]) == 1
        assert len(by_sev[Severity.INFO]) == 0

    def test_has_findings_at_or_above(self):
        f = make_finding(Severity.HIGH)
        result = ScanResult(findings=(f,), scanned_files=1, duration_ms=1.0)
        assert result.has_findings_at_or_above(Severity.HIGH)
        assert result.has_findings_at_or_above(Severity.MEDIUM)
        assert not result.has_findings_at_or_above(Severity.CRITICAL)

    def test_empty_findings(self):
        result = ScanResult(findings=(), scanned_files=0, duration_ms=0.0)
        assert not result.has_findings_at_or_above(Severity.INFO)
        assert all(len(v) == 0 for v in result.by_severity.values())
