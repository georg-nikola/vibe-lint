from __future__ import annotations
import ast
from pathlib import Path
import pytest


def parse(source: str) -> ast.AST:
    return ast.parse(source)


def check_rule(rule, source: str, path: Path = Path("test.py")):
    tree = parse(source)
    return rule.check(tree, source, path)
