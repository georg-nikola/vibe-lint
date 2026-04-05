from __future__ import annotations
from typing import Protocol, runtime_checkable
from ..models import ScanResult


@runtime_checkable
class Reporter(Protocol):
    def report(self, result: ScanResult) -> str: ...
