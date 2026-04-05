from __future__ import annotations
from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich import box
from ..models import ScanResult, Severity, Finding

_SEVERITY_COLORS = {
    Severity.INFO: "bright_blue",
    Severity.LOW: "green",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "red",
    Severity.CRITICAL: "bold red",
}


class ConsoleReporter:
    def __init__(self, console: Console | None = None):
        self._console = console or Console()

    def report(self, result: ScanResult) -> str:
        if not result.findings:
            self._console.print(
                f"[green]No findings.[/green] Scanned {result.scanned_files} file(s) "
                f"in {result.duration_ms:.1f}ms."
            )
            return ""

        table = Table(
            box=box.ROUNDED,
            show_header=True,
            header_style="bold",
            expand=False,
        )
        table.add_column("Severity", min_width=8)
        table.add_column("Rule", min_width=10)
        table.add_column("Location", min_width=20)
        table.add_column("Message")

        for finding in sorted(result.findings, key=lambda f: (-f.severity, str(f.location.path))):
            color = _SEVERITY_COLORS.get(finding.severity, "white")
            sev_text = Text(str(finding.severity), style=color)
            loc = f"{finding.location.path}:{finding.location.line}"
            table.add_row(sev_text, finding.rule_id, loc, finding.message)

        self._console.print(table)

        by_sev = result.by_severity
        parts = []
        for sev in reversed(Severity):
            count = len(by_sev[sev])
            if count:
                color = _SEVERITY_COLORS[sev]
                parts.append(f"[{color}]{count} {sev}[/{color}]")

        summary = ", ".join(parts)
        self._console.print(
            f"\nFound {len(result.findings)} issue(s) ({summary}) "
            f"in {result.scanned_files} file(s), {result.duration_ms:.1f}ms"
        )
        return ""
