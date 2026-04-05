from __future__ import annotations
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from .models import Severity


@dataclass
class Config:
    enabled_rules: list[str] = field(default_factory=list)
    disabled_rules: list[str] = field(default_factory=list)
    ignore_patterns: list[str] = field(default_factory=list)
    fail_on: Severity = Severity.HIGH
    output_format: str = "console"
    offline: bool = False

    def merge(self, **overrides) -> "Config":
        data = {k: v for k, v in vars(self).items()}
        for k, v in overrides.items():
            if v is not None:
                data[k] = v
        return Config(**data)


def load_config(start_path: Path = Path(".")) -> Config:
    for candidate in [start_path, *start_path.parents]:
        config_file = candidate / ".vibe-lint.toml"
        if config_file.exists():
            with open(config_file, "rb") as f:
                data = tomllib.load(f)
            return _parse_config(data)
    return Config()


def _parse_config(data: dict) -> Config:
    vl = data.get("vibe-lint", data)
    fail_on_raw = vl.get("fail_on", "HIGH")
    try:
        fail_on = Severity[fail_on_raw.upper()]
    except KeyError:
        fail_on = Severity.HIGH
    return Config(
        enabled_rules=vl.get("enabled_rules", []),
        disabled_rules=vl.get("disabled_rules", []),
        ignore_patterns=vl.get("ignore_patterns", []),
        fail_on=fail_on,
        output_format=vl.get("output_format", "console"),
        offline=vl.get("offline", False),
    )
