from __future__ import annotations
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest
from vibe_lint.pypi import PyPIChecker, PackageStatus


@pytest.fixture
def checker():
    with tempfile.TemporaryDirectory() as tmpdir:
        yield PyPIChecker(db_path=Path(tmpdir) / "test.db")


class TestPyPIChecker:
    def test_init_creates_db(self, checker):
        assert checker._db_path.exists()

    def test_exists_returns_cached(self, checker):
        # Pre-populate cache
        checker._cache("requests", PackageStatus.EXISTS)
        result = checker.exists("requests")
        assert result == PackageStatus.EXISTS

    def test_not_found_cached(self, checker):
        checker._cache("totally-fake-package-xyz", PackageStatus.NOT_FOUND)
        result = checker.exists("totally-fake-package-xyz")
        assert result == PackageStatus.NOT_FOUND

    def test_normalizes_package_name(self, checker):
        checker._cache("my-package", PackageStatus.EXISTS)
        result = checker.exists("my_package")
        assert result == PackageStatus.EXISTS

    def test_queries_pypi_on_cache_miss(self, checker):
        mock_response = MagicMock()
        mock_response.status_code = 200
        with patch("requests.head", return_value=mock_response) as mock_head:
            result = checker.exists("numpy")
        assert result == PackageStatus.EXISTS

    def test_returns_not_found_on_404(self, checker):
        mock_response = MagicMock()
        mock_response.status_code = 404
        with patch("requests.head", return_value=mock_response):
            result = checker._query_pypi("fake-package-that-does-not-exist-xyz123")
        assert result == PackageStatus.NOT_FOUND

    def test_returns_unknown_on_network_error(self, checker):
        import requests
        with patch("requests.head", side_effect=requests.RequestException("timeout")):
            result = checker._query_pypi("some-package")
        assert result == PackageStatus.UNKNOWN

    def test_returns_unknown_on_other_status(self, checker):
        mock_response = MagicMock()
        mock_response.status_code = 500
        with patch("requests.head", return_value=mock_response):
            result = checker._query_pypi("some-package")
        assert result == PackageStatus.UNKNOWN

    def test_caches_result_after_query(self, checker):
        mock_response = MagicMock()
        mock_response.status_code = 200
        with patch("requests.head", return_value=mock_response) as mock_head:
            checker.exists("numpy")
            checker.exists("numpy")
        # Should only call requests.head once (second call is from cache)
        assert mock_head.call_count == 1
