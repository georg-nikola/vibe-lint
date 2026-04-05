from __future__ import annotations
import json
from ..models import ScanResult, Severity, Finding
from ..__init__ import __version__

_SEVERITY_TO_SARIF = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def _finding_to_result(finding: Finding) -> dict:
    return {
        "ruleId": finding.rule_id,
        "level": _SEVERITY_TO_SARIF.get(finding.severity, "warning"),
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": str(finding.location.path),
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {
                        "startLine": finding.location.line,
                        "startColumn": finding.location.column + 1,
                    },
                }
            }
        ],
        "fixes": (
            [
                {
                    "description": {"text": finding.fix_suggestion},
                }
            ]
            if finding.fix_suggestion
            else []
        ),
    }


class SARIFReporter:
    def report(self, result: ScanResult) -> str:
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "vibe-lint",
                            "version": __version__,
                            "informationUri": "https://github.com/your-org/vibe-lint",
                            "rules": [],
                        }
                    },
                    "results": [_finding_to_result(f) for f in result.findings],
                }
            ],
        }
        return json.dumps(sarif, indent=2)
