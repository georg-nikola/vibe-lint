from __future__ import annotations
import tempfile
from pathlib import Path
from typer.testing import CliRunner
from vibe_lint.cli import app


runner = CliRunner()


class TestCLI:
    def test_version_command(self):
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "vibe-lint" in result.output

    def test_scan_clean_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "clean.py").write_text("x = 1\n")
            result = runner.invoke(app, ["scan", tmpdir, "--offline"])
        assert result.exit_code == 0

    def test_scan_with_debug_finding_exits_1(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "app.py").write_text("DEBUG = True\n")
            result = runner.invoke(app, ["scan", tmpdir, "--offline", "--fail-on", "MEDIUM"])
        assert result.exit_code == 1

    def test_scan_json_format(self):
        import json
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "clean.py").write_text("x = 1\n")
            result = runner.invoke(app, ["scan", tmpdir, "--offline", "--format", "json"])
        assert result.exit_code == 0
        # Output should be valid JSON
        data = json.loads(result.output)
        assert "findings" in data

    def test_scan_sarif_format(self):
        import json
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "clean.py").write_text("x = 1\n")
            result = runner.invoke(app, ["scan", tmpdir, "--offline", "--format", "sarif"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["version"] == "2.1.0"

    def test_scan_disable_rule(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "app.py").write_text("DEBUG = True\n")
            result = runner.invoke(
                app, ["scan", tmpdir, "--offline", "--disable", "VL005", "--fail-on", "MEDIUM"]
            )
        assert result.exit_code == 0

    def test_scan_invalid_severity_exits_2(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            result = runner.invoke(app, ["scan", tmpdir, "--offline", "--fail-on", "BOGUS"])
        assert result.exit_code == 2

    def test_scan_default_path(self):
        # Should not crash when no paths given - but we can't easily test default dir
        # Just ensure the help doesn't error
        result = runner.invoke(app, ["scan", "--help"])
        assert result.exit_code == 0
