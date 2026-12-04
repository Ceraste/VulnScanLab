"""SPA 动态爬虫测试：XHR/fetch 捕获、JSON 模板生成、URL 结构去重。"""
from __future__ import annotations

import os

import pytest

from app.scanner.crawler import (
    captured_templates,
    crawl,
    structural_key,
)
from app.scanner.http_client import HttpClient, ScopeLimits
from app.scanner.models import ParamLocation

pytestmark = pytest.mark.skipif(
    os.environ.get("VULNSCAN_BROWSER", "1") in ("0", "false", "False"),
    reason="browser disabled",
)


@pytest.fixture(scope="module")
def validator(lab_server):
    from urllib.parse import urlsplit
    from app.scanner.browser import BrowserUnavailable, BrowserValidator

    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    v = BrowserValidator(scope, timeout_ms=8000)
    try:
        v._ensure_browser()
    except BrowserUnavailable as exc:
        pytest.skip(f"chromium unavailable: {exc}")
    yield v
    v.close()


@pytest.fixture
def client(lab_server):
    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    c = HttpClient(scope, rate_per_second=50, request_budget=100)
    yield c
    c.close()


def test_structural_key_collapses_ids():
    assert structural_key("http://x/article/1") == structural_key("http://x/article/999")
    assert structural_key("http://x/list?id=1&page=2") == structural_key("http://x/list?page=9&id=7")
    assert structural_key("http://x/article/1") != structural_key("http://x/news/1")
    uid = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
    assert structural_key(f"http://x/item/{uid}") == structural_key(
        "http://x/item/00000000-0000-0000-0000-000000000000")


def test_browser_capture_xhr_and_build_templates(validator, lab_server, client):
    rendered = validator.crawl_page(f"{lab_server}/spa")
    assert rendered is not None and len(rendered) == 4
    _, _, _, captured = rendered
    urls = [c["url"] for c in captured]
    assert any("/spa/api?tag=hello" in u for u in urls), urls
    assert any(c["method"] == "POST" for c in captured), captured

    templates = captured_templates(captured, f"{lab_server}/spa", client.scope)
    get_tpl = [t for t in templates if t.method == "GET" and "/spa/api" in t.url]
    post_tpl = [t for t in templates if t.method == "POST" and "/spa/api" in t.url]
    assert get_tpl and post_tpl
    # 查询串应被拆成参数，且 URL 去掉 query
    assert "?" not in get_tpl[0].url
    assert any(p.name == "tag" for p in get_tpl[0].parameters), get_tpl[0].parameters
    # JSON 抓包应拆出嵌套路径
    names = {p.name for p in post_tpl[0].parameters}
    assert "filter.keyword" in names and "page" in names, names
    assert all(p.location == ParamLocation.JSON for p in post_tpl[0].parameters)


def test_render_crawl_includes_captured_templates(validator, lab_server, client):
    result = crawl(client, [f"{lab_server}/spa"], client.scope,
                   depth=0, max_pages=1, browser=validator, render=True)
    methods = {(t.method, t.url) for t in result.templates}
    assert any(m == "POST" and "/spa/api" in u for m, u in methods), methods
    assert any("XHR" in note for note in result.notes), result.notes