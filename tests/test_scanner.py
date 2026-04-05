from __future__ import annotations
import tempfile
from pathlib import Path
import pytest
from vibe_lint.config import Config
from vibe_lint.scanner import Scanner
from vibe_lint.models import Severity


class TestScanner:
    def test_scan_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config = Config(offline=True)
            scanner = Scanner(config)
            result = scanner.scan_paths([Path(tmpdir)])
        assert result.scanned_files == 0
        assert len(result.findings) == 0

    def test_scan_clean_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f = Path(tmpdir) / "clean.py"
            f.write_text("x = 1\nprint(x)\n")
            config = Config(offline=True)
            scanner = Scanner(config)
            result = scanner.scan_paths([f])
        assert result.scanned_files == 1
        assert len(result.findings) == 0

    def test_scan_detects_debug_flag(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f = Path(tmpdir) / "app.py"
            f.write_text("DEBUG = True\n")
            config = Config(offline=True)
            scanner = Scanner(config)
            result = scanner.scan_paths([f])
        assert result.scanned_files == 1
        assert any(fi.rule_id == "VL005" for fi in result.findings)

    def test_scan_respects_disabled_rules(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f = Path(tmpdir) / "app.py"
            f.write_text("DEBUG = True\n")
            config = Config(offline=True, disabled_rules=["VL005"])
            scanner = Scanner(config)
            result = scanner.scan_paths([f])
        assert not any(fi.rule_id == "VL005" for fi in result.findings)

    def test_scan_respects_enabled_rules(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f = Path(tmpdir) / "app.py"
            f.write_text("DEBUG = True\n")
            config = Config(offline=True, enabled_rules=["VL001"])
            scanner = Scanner(config)
            result = scanner.scan_paths([f])
        # Only VL001 is enabled, so VL005 findings should not appear
        assert not any(fi.rule_id == "VL005" for fi in result.findings)

    def test_scan_ignores_patterns(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f = Path(tmpdir) / "migrations.py"
            f.write_text("DEBUG = True\n")
            config = Config(offline=True, ignore_patterns=["migrations.py"])
            scanner = Scanner(config)
            result = scanner.scan_paths([f])
        assert result.scanned_files == 0

    def test_scan_handles_syntax_error(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f = Path(tmpdir) / "broken.py"
            f.write_text("def foo(\n")  # syntax error
            config = Config(offline=True)
            scanner = Scanner(config)
            result = scanner.scan_paths([f])
        # Should not raise; file is attempted but yields no findings
        assert len(result.findings) == 0

    def test_scan_directory_recursive(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            subdir = Path(tmpdir) / "sub"
            subdir.mkdir()
            (subdir / "app.py").write_text("DEBUG = True\n")
            (Path(tmpdir) / "main.py").write_text("x = 1\n")
            config = Config(offline=True)
            scanner = Scanner(config)
            result = scanner.scan_paths([Path(tmpdir)])
        assert result.scanned_files == 2
        assert any(fi.rule_id == "VL005" for fi in result.findings)

    def test_scan_duration_is_positive(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config = Config(offline=True)
            scanner = Scanner(config)
            result = scanner.scan_paths([Path(tmpdir)])
        assert result.duration_ms >= 0
