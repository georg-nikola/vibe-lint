from __future__ import annotations
import tempfile
from pathlib import Path
import pytest
from vibe_lint.config import Config, load_config, _parse_config
from vibe_lint.models import Severity


class TestConfig:
    def test_defaults(self):
        c = Config()
        assert c.fail_on == Severity.HIGH
        assert c.output_format == "console"
        assert c.offline is False
        assert c.enabled_rules == []
        assert c.disabled_rules == []

    def test_merge_overrides(self):
        c = Config()
        c2 = c.merge(output_format="json", offline=True)
        assert c2.output_format == "json"
        assert c2.offline is True
        # original unchanged
        assert c.output_format == "console"

    def test_merge_skips_none(self):
        c = Config(output_format="json")
        c2 = c.merge(output_format=None)
        assert c2.output_format == "json"

    def test_merge_fail_on(self):
        c = Config()
        c2 = c.merge(fail_on=Severity.MEDIUM)
        assert c2.fail_on == Severity.MEDIUM


class TestLoadConfig:
    def test_returns_default_when_no_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config = load_config(Path(tmpdir))
        assert isinstance(config, Config)
        assert config.fail_on == Severity.HIGH

    def test_loads_toml_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_file = Path(tmpdir) / ".vibe-lint.toml"
            config_file.write_text(
                '[vibe-lint]\nfail_on = "MEDIUM"\noutput_format = "json"\noffline = true\n'
            )
            config = load_config(Path(tmpdir))
        assert config.fail_on == Severity.MEDIUM
        assert config.output_format == "json"
        assert config.offline is True

    def test_loads_disabled_rules(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_file = Path(tmpdir) / ".vibe-lint.toml"
            config_file.write_text('[vibe-lint]\ndisabled_rules = ["VL001", "VL002"]\n')
            config = load_config(Path(tmpdir))
        assert "VL001" in config.disabled_rules

    def test_invalid_severity_falls_back_to_high(self):
        data = {"vibe-lint": {"fail_on": "BOGUS"}}
        config = _parse_config(data)
        assert config.fail_on == Severity.HIGH
