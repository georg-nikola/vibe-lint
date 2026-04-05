from __future__ import annotations
import json
from ..models import ScanResult


class JSONReporter:
    def report(self, result: ScanResult) -> str:
        data = {
            "scanned_files": result.scanned_files,
            "duration_ms": result.duration_ms,
            "total_findings": len(result.findings),
            "findings": [f.to_dict() for f in result.findings],
        }
        return json.dumps(data, indent=2)
