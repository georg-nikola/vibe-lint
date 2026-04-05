from __future__ import annotations
import re
import sqlite3
import time
from enum import Enum
from pathlib import Path
import requests

# PEP 508 / PEP 503 normalized package name pattern
_VALID_PACKAGE_NAME = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")

_CACHE_DIR = Path.home() / ".cache" / "vibe-lint"
_DB_PATH = _CACHE_DIR / "pypi.db"
_TTL_EXISTS = 30 * 24 * 3600
_TTL_NOT_FOUND = 24 * 3600


class PackageStatus(Enum):
    EXISTS = "exists"
    NOT_FOUND = "not_found"
    UNKNOWN = "unknown"


class PyPIChecker:
    def __init__(self, db_path: Path = _DB_PATH):
        self._db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self._db_path) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS packages "
                "(name TEXT PRIMARY KEY, status TEXT, checked_at REAL)"
            )

    def exists(self, package: str) -> PackageStatus:
        normalized = package.lower().replace("_", "-")
        if not _VALID_PACKAGE_NAME.match(normalized):
            return PackageStatus.UNKNOWN
        cached = self._get_cached(normalized)
        if cached is not None:
            return cached
        status = self._query_pypi(normalized)
        self._cache(normalized, status)
        return status

    def _get_cached(self, name: str) -> PackageStatus | None:
        with sqlite3.connect(self._db_path) as conn:
            row = conn.execute(
                "SELECT status, checked_at FROM packages WHERE name=?", (name,)
            ).fetchone()
        if row is None:
            return None
        status, checked_at = row
        ttl = _TTL_EXISTS if status == PackageStatus.EXISTS.value else _TTL_NOT_FOUND
        if time.time() - checked_at > ttl:
            return None
        return PackageStatus(status)

    def _cache(self, name: str, status: PackageStatus) -> None:
        with sqlite3.connect(self._db_path) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO packages (name, status, checked_at) VALUES (?,?,?)",
                (name, status.value, time.time()),
            )

    def _query_pypi(self, package: str) -> PackageStatus:
        try:
            r = requests.head(
                f"https://pypi.org/pypi/{package}/json",
                timeout=3,
                allow_redirects=True,
            )
            if r.status_code == 200:
                return PackageStatus.EXISTS
            if r.status_code == 404:
                return PackageStatus.NOT_FOUND
            return PackageStatus.UNKNOWN
        except (requests.RequestException, OSError):
            return PackageStatus.UNKNOWN
