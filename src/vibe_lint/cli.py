from __future__ import annotations
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from . import __version__
from .config import load_config
from .models import Severity
from .scanner import Scanner
from .reporters import get_reporter

app = typer.Typer(
    name="vibe-lint",
    help="Lightweight security scanner for AI-generated Python code.",
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True)


@app.command()
def scan(
    paths: list[Path] = typer.Argument(
        default=None,
        help="Files or directories to scan. Defaults to current directory.",
        show_default=False,
    ),
    output_format: Optional[str] = typer.Option(
        None,
        "--format",
        "-f",
        help="Output format: console, json, sarif",
    ),
    fail_on: Optional[str] = typer.Option(
        None,
        "--fail-on",
        help="Exit with code 1 if findings at or above this severity: INFO, LOW, MEDIUM, HIGH, CRITICAL",
    ),
    disable: Optional[list[str]] = typer.Option(
        None,
        "--disable",
        "-d",
        help="Disable specific rules by ID or name (can be repeated)",
    ),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Skip PyPI package validation",
    ),
    config_path: Optional[Path] = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to .vibe-lint.toml config file",
    ),
) -> None:
    """Scan Python files for AI-generated code anti-patterns."""
    if paths is None or len(paths) == 0:
        paths = [Path(".")]

    # Load config — if --config points to a file, load it directly; otherwise search upward
    if config_path is not None:
        if config_path.is_file():
            from .config import _parse_config
            import tomllib
            with open(config_path, "rb") as _f:
                config = _parse_config(tomllib.load(_f))
        else:
            config = load_config(config_path)
    else:
        config = load_config(paths[0] if paths else Path("."))

    # Apply CLI overrides
    overrides: dict = {}
    if output_format is not None:
        overrides["output_format"] = output_format
    if fail_on is not None:
        try:
            overrides["fail_on"] = Severity[fail_on.upper()]
        except KeyError:
            err_console.print(f"[red]Invalid severity level: {fail_on}[/red]")
            raise typer.Exit(2)
    if disable:
        overrides["disabled_rules"] = list(disable)
    if offline:
        overrides["offline"] = True

    config = config.merge(**overrides)

    # Run scanner
    scanner = Scanner(config)
    result = scanner.scan_paths(paths)

    # Report
    reporter = get_reporter(config.output_format)
    output = reporter.report(result)
    if output:
        if config.output_format in ("json", "sarif"):
            sys.stdout.write(output + "\n")
        else:
            console.print(output)

    # Exit code
    if result.has_findings_at_or_above(config.fail_on):
        raise typer.Exit(1)


@app.command()
def version() -> None:
    """Show version information."""
    console.print(f"vibe-lint {__version__}")


if __name__ == "__main__":
    app()
