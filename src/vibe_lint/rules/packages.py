from __future__ import annotations
import ast
from pathlib import Path
from .base import RuleMetadata, make_finding
from ..models import Finding, Severity
from ..pypi import PyPIChecker, PackageStatus

_METADATA = RuleMetadata(
    id="VL002",
    name="suspicious-packages",
    description=(
        "Detects imports of packages that do not exist on PyPI (potential slopsquatting / "
        "hallucinated packages by LLMs)."
    ),
    default_severity=Severity.HIGH,
    category="supply-chain",
)

# Known stdlib modules to skip (partial list of common ones)
_STDLIB_MODULES = {
    "abc", "ast", "asyncio", "builtins", "collections", "contextlib", "copy",
    "dataclasses", "datetime", "decimal", "enum", "functools", "hashlib", "hmac",
    "html", "http", "io", "itertools", "json", "logging", "math", "multiprocessing",
    "operator", "os", "pathlib", "pickle", "platform", "pprint", "queue", "random",
    "re", "shutil", "signal", "socket", "sqlite3", "ssl", "stat", "string",
    "struct", "subprocess", "sys", "tempfile", "threading", "time", "timeit",
    "traceback", "typing", "unicodedata", "unittest", "urllib", "uuid", "warnings",
    "weakref", "xml", "zipfile", "zlib", "base64", "binascii", "calendar",
    "cgi", "cgitb", "chunk", "cmath", "cmd", "code", "codecs", "codeop",
    "compileall", "concurrent", "configparser", "contextvars", "copyreg",
    "csv", "ctypes", "curses", "dbm", "difflib", "dis", "doctest",
    "email", "encodings", "errno", "faulthandler", "filecmp", "fileinput",
    "fnmatch", "fractions", "ftplib", "gc", "getopt", "getpass", "gettext",
    "glob", "grp", "gzip", "heapq", "imaplib", "importlib", "inspect",
    "ipaddress", "keyword", "lib2to3", "linecache", "locale", "lzma",
    "mailbox", "marshal", "mimetypes", "mmap", "modulefinder", "netrc",
    "nis", "nntplib", "numbers", "opcode", "optparse", "ossaudiodev",
    "parser", "pdb", "pkgutil", "plistlib", "poplib", "posix", "posixpath",
    "pprint", "profile", "pstats", "pty", "pwd", "py_compile", "pyclbr",
    "pydoc", "readline", "reprlib", "resource", "rlcompleter", "runpy",
    "sched", "secrets", "select", "selectors", "shelve", "smtpd", "smtplib",
    "sndhdr", "spwd", "statistics", "stringprep", "sunau", "symtable",
    "sysconfig", "syslog", "tabnanny", "tarfile", "telnetlib", "termios",
    "test", "textwrap", "tty", "turtle", "turtledemo", "types",
    "uu", "venv", "wave", "wsgiref", "xdrlib", "xmlrpc", "zipapp",
    "zipimport", "zoneinfo", "_thread", "__future__",
}


class PackagesRule:
    metadata = _METADATA

    def __init__(self, checker: PyPIChecker | None = None, offline: bool = False):
        self._checker = checker if checker is not None else PyPIChecker()
        self._offline = offline

    def check(self, tree: ast.AST, source: str, path: Path) -> list[Finding]:
        if self._offline:
            return []

        checker = self._checker
        findings: list[Finding] = []
        source_lines = source.splitlines()
        seen: set[str] = set()

        for node in ast.walk(tree):
            packages: list[str] = []

            if isinstance(node, ast.Import):
                packages = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    packages = [node.module.split(".")[0]]

            for pkg in packages:
                if pkg in seen or pkg in _STDLIB_MODULES:
                    continue
                seen.add(pkg)

                status = checker.exists(pkg)
                if status == PackageStatus.NOT_FOUND:
                    findings.append(
                        make_finding(
                            node=node,
                            metadata=_METADATA,
                            message=(
                                f"Package '{pkg}' not found on PyPI. "
                                "This may be a hallucinated package name (slopsquatting risk)."
                            ),
                            path=path,
                            source_lines=source_lines,
                            fix_suggestion=(
                                f"Verify '{pkg}' is the correct package name. "
                                f"Check PyPI: https://pypi.org/search/?q={pkg}"
                            ),
                        )
                    )

        return findings
