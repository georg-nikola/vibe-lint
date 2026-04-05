from .base import Reporter
from .console import ConsoleReporter
from .json_reporter import JSONReporter
from .sarif import SARIFReporter

__all__ = ["Reporter", "ConsoleReporter", "JSONReporter", "SARIFReporter"]


def get_reporter(fmt: str) -> Reporter:
    match fmt.lower():
        case "json":
            return JSONReporter()
        case "sarif":
            return SARIFReporter()
        case _:
            return ConsoleReporter()
