from __future__ import annotations
import ast
import fnmatch
import sys
import time
from pathlib import Path
from typing import Iterable

from .config import Config
from .models import Finding, ScanResult
from .rules import ALL_RULES
from .rules.base import Rule
from .rules.packages import PackagesRule


# Path components that are always skipped regardless of user config
_DEFAULT_SKIP_DIRS = frozenset({
    "venv", ".venv", "env", ".env",
    "site-packages", "dist-packages",
    "node_modules", ".git",
})


class Scanner:
    def __init__(self, config: Config, rules: list[Rule] | None = None):
        self._config = config
        self._rules = self._resolve_rules(rules or ALL_RULES)

    def _resolve_rules(self, rules: list[Rule]) -> list[Rule]:
        result = []
        for rule in rules:
            rule_id = rule.metadata.id
            rule_name = rule.metadata.name

            # If enabled_rules is set, only include those
            if self._config.enabled_rules:
                if rule_id not in self._config.enabled_rules and rule_name not in self._config.enabled_rules:
                    continue

            # Skip disabled rules
            if rule_id in self._config.disabled_rules or rule_name in self._config.disabled_rules:
                continue

            # For packages rule, pass offline flag
            if isinstance(rule, PackagesRule):
                rule = PackagesRule(offline=self._config.offline)

            result.append(rule)
        return result

    def scan_paths(self, paths: Iterable[Path]) -> ScanResult:
        start = time.monotonic()
        all_findings: list[Finding] = []
        scanned = 0

        for path in paths:
            if path.is_dir():
                root = path.resolve()
                for py_file in path.rglob("*.py"):
                    # Skip symlinks that escape the scan root
                    if py_file.is_symlink() and not py_file.resolve().is_relative_to(root):
                        continue
                    # Skip vendored/virtual-environment directories
                    if any(part in _DEFAULT_SKIP_DIRS for part in py_file.parts):
                        continue
                    if not self._is_ignored(py_file):
                        file_findings = self._scan_file(py_file)
                        all_findings.extend(file_findings)
                        scanned += 1
            elif path.suffix == ".py" and not self._is_ignored(path):
                all_findings.extend(self._scan_file(path))
                scanned += 1

        duration_ms = (time.monotonic() - start) * 1000
        return ScanResult(
            findings=tuple(all_findings),
            scanned_files=scanned,
            duration_ms=duration_ms,
        )

    def _is_ignored(self, path: Path) -> bool:
        path_str = str(path)
        for pattern in self._config.ignore_patterns:
            if fnmatch.fnmatch(path_str, pattern) or fnmatch.fnmatch(path.name, pattern):
                return True
        return False

    def _scan_file(self, path: Path) -> list[Finding]:
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []

        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError:
            return []

        findings: list[Finding] = []
        for rule in self._rules:
            try:
                findings.extend(rule.check(tree, source, path))
            except Exception as exc:  # noqa: BLE001 - don't let one rule crash the whole scan
                print(
                    f"vibe-lint: rule '{rule.metadata.id}' failed on {path}: {exc}",
                    file=sys.stderr,
                )

        return findings
