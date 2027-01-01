"""Integration tests for MWAVS plugins against the local demo server."""

import threading
import time
from http.server import HTTPServer

import pytest

from demo_environment.vulnerable_demo_server import VulnerableHandler
from mwavs.cli.arguments import parse_arguments
from mwavs.core.config import ScannerConfig
from mwavs.core.engine import HTTPEngine
from mwavs.core.utils import URLUtils
from mwavs.plugins import discover_plugins, get_plugin
from mwavs.plugins.base import PluginContext


@pytest.fixture(scope="module")
def demo_server_url():
    """Start the local vulnerable demo server on an ephemeral port."""
    server = HTTPServer(("127.0.0.1", 0), VulnerableHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()


def _make_context(engine: HTTPEngine, config: ScannerConfig, url: str) -> PluginContext:
    params = URLUtils.get_query_params(url)
    return PluginContext(
        target_url=url,
        config=config,
        engine=engine,
        parameters={k: v[0] if len(v) == 1 else v for k, v in params.items()},
        baseline_response=engine.get_baseline(url),
    )


def _run_plugin(plugin_name: str, url: str):
    discover_plugins()
    config = ScannerConfig()
    config.target_url = url
    config.request.timeout = 5.0
    with HTTPEngine(config) as engine:
        ctx = _make_context(engine, config, url)
        plugin = get_plugin(plugin_name, config)
        return plugin.run(engine, url, ctx)


def test_headers_plugin_against_demo(demo_server_url):
    res = _run_plugin("headers", f"{demo_server_url}/")
    assert res.completed
    assert res.has_findings


def test_xss_plugin_groups_per_context(demo_server_url):
    res = _run_plugin("xss", f"{demo_server_url}/xss?query=test")
    assert res.completed
    assert len(res.findings) == 1


def test_sqli_plugin_against_demo(demo_server_url):
    res = _run_plugin("sqli", f"{demo_server_url}/sqli?id=1")
    assert res.completed
    assert res.has_findings


def test_openredirect_plugin_against_demo(demo_server_url):
    res = _run_plugin("openredirect", f"{demo_server_url}/redirect?url=test")
    assert res.completed
    assert res.has_findings


def test_dir_plugin_finds_admin(demo_server_url):
    res = _run_plugin("dir", f"{demo_server_url}/")
    assert res.completed
    paths = [f.url for f in res.findings]
    assert any("/admin" in p for p in paths)


def test_lfi_plugin_against_demo(demo_server_url):
    res = _run_plugin("lfi", f"{demo_server_url}/lfi?file=welcome.txt")
    assert res.completed and not res.errors
    assert res.has_findings


def test_idor_plugin_against_demo(demo_server_url):
    res = _run_plugin("idor", f"{demo_server_url}/idor?id=1")
    assert res.completed and not res.errors
    assert res.has_findings


def test_cors_plugin_against_demo(demo_server_url):
    res = _run_plugin("cors", f"{demo_server_url}/cors")
    assert res.completed and not res.errors
    assert res.has_findings


def test_js_xss_accepted_by_cli():
    args = parse_arguments(["--url", "http://127.0.0.1:8888", "--scan", "js_xss"])
    assert args.scan == "js_xss"


def test_ssrf_completes_quickly(demo_server_url):
    start = time.time()
    res = _run_plugin("ssrf", f"{demo_server_url}/redirect?url=test")
    elapsed = time.time() - start
    assert res.completed
    assert elapsed < 20.0
