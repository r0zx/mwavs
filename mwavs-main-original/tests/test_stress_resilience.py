"""
Unit and Regression Test Suite for MWAVS Core and Plugins.
"""

import pytest
from mwavs.core.config import ScannerConfig
from mwavs.core.response_wrapper import ResponseWrapper
from mwavs.core.utils import URLUtils, ResponseAnalyzer
from mwavs.plugins import discover_plugins, get_plugin


class TestURLUtils:
    def test_get_base_url_and_path(self):
        url = "https://example.com:8080/portal/index.php?id=1#sec"
        assert URLUtils.get_base_url(url) == "https://example.com:8080"
        assert URLUtils.get_path(url) == "/portal/index.php"

    def test_extract_query_params(self):
        url = "https://example.com/api?user=admin&role=sec&id=42"
        params = URLUtils.get_query_params(url)
        assert params['user'] == ['admin']
        assert params['role'] == ['sec']
        assert params['id'] == ['42']

    def test_empty_query_params(self):
        url = "https://example.com/about-us"
        assert URLUtils.get_query_params(url) == {}

    def test_is_static_resource(self):
        assert URLUtils.is_static_resource("https://example.com/logo.png")
        assert URLUtils.is_static_resource("https://example.com/style.css")
        assert not URLUtils.is_static_resource("https://example.com/search.php?q=1")


class TestResponseAnalyzer:
    def test_detect_waf_on_clean_headers(self):
        headers = {'Content-Type': 'text/html; charset=utf-8', 'Server': 'Apache'}
        body = "<html><body>Welcome to the academic portal</body></html>"
        waf = ResponseAnalyzer.detect_waf(headers, body)
        assert waf is None

    def test_detect_sql_error_valid_patterns(self):
        normal_text = "Standard error: query syntax was invalid in sentence structure."
        assert ResponseAnalyzer.detect_sql_error(normal_text) is None

        db_err = "Fatal error: check the manual that corresponds to your MySQL server version"
        match = ResponseAnalyzer.detect_sql_error(db_err)
        assert match is not None


class TestPluginSystem:
    def test_all_plugins_discovered(self):
        registry = discover_plugins()
        assert len(registry) >= 8
        for name in ['xss', 'sqli', 'dir', 'headers', 'cors', 'openredirect']:
            assert name in registry

    def test_xss_non_html_rejection(self):
        config = ScannerConfig()
        xss_plugin = get_plugin("xss", config)
        resp = ResponseWrapper(
            status_code=200,
            headers={'Content-Type': 'application/json'},
            body=b'{"status": "ok"}',
            url="https://example.com/api",
            elapsed_time=0.1,
            request_fingerprint="test1234"
        )
        assert not resp.is_html
        assert not xss_plugin._is_xss_confirmed(resp, "<script>alert(1)</script>", "XSS123")

    def test_headers_plugin_structure(self):
        config = ScannerConfig()
        headers_plugin = get_plugin("headers", config)
        assert hasattr(headers_plugin, "SECURITY_HEADERS")
        assert "Content-Security-Policy" in headers_plugin.SECURITY_HEADERS
