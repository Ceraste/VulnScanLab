"""副作用防护测试：扫描器默认不得向写操作接口发探测请求。

背景：一次真实扫描把 /employee/add、/employee/delete、/admin/user/role
当作普通输入点，SQL 布尔探测产生了真实数据变更。这里用带计数器的靶场
接口把“绝不应该发生的请求”变成可断言的事实。
"""
from __future__ import annotations

import pytest

from app.scanner.http_client import HttpClient, ScopeLimits
from app.scanner.models import ParamLocation, ParameterRef, RequestTemplate, ScanContext
from app.scanner.safety import StateChangingBlocked, classify
from app.scanner.baseline import collect_baseline
from app.scanner.plugins import get_plugin, load_builtin_plugins

load_builtin_plugins()


# ---------------------------------------------------------------- 分类逻辑
@pytest.mark.parametrize("method,url,expect", [
    ("GET", "https://x/employees?kw=a", True),
    ("GET", "https://x/notices?q=a", True),
    ("GET", "https://x/employee/detail?id=1", True),
    ("GET", "https://x/employee/delete?id=1", False),
    ("GET", "https://x/logout", False),
    ("POST", "https://x/employee/add", False),
    ("POST", "https://x/admin/user/role", False),
    ("POST", "https://x/profile/password", False),
    ("POST", "https://x/file/upload", False),
    ("POST", "https://x/notice/add", False),
    ("PUT", "https://x/api/items/1", False),
    ("DELETE", "https://x/api/items/1", False),
])
def test_classify_state_changing(method, url, expect):
    allowed, _reason = classify(method, url)
    assert allowed is expect


def test_classify_allowlist_overrides_default():
    allowed, reason = classify("POST", "https://x/write/search", allowlist=["/write/search"])
    assert allowed is True and reason == "allowlisted"


def test_classify_detects_sensitive_field_names():
    allowed, reason = classify("GET", "https://x/report", ["new_password"])
    assert allowed is False
    assert "sensitive" in reason


# ---------------------------------------------------------------- 爬虫过滤
def _client(lab_server):
    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    return HttpClient(scope, rate_per_second=100, request_budget=200)


def _reset_writes(lab_server):
    import httpx
    httpx.post(f"{lab_server}/writes/reset", trust_env=False, timeout=10)


def _write_counters(lab_server):
    import httpx
    return httpx.get(f"{lab_server}/writes/summary", trust_env=False, timeout=10).json()["counters"]


def test_crawl_skips_write_forms_and_keeps_readonly(lab_server):
    from app.scanner.crawler import crawl

    client = _client(lab_server)
    result = crawl(client, [f"{lab_server}/safety/demo"], client.scope,
                   depth=0, max_pages=1)
    client.close()

    urls = {t.url for t in result.templates}
    methods = {(t.method, t.url) for t in result.templates}

    # 只读查询保留
    assert any(u.endswith("/sqli/string") for u in urls), urls
    # 写操作全部剔除
    for bad in ("/write/add", "/write/delete", "/write/role", "/write/delete_get"):
        assert not any(u.endswith(bad) for u in urls), f"{bad} 不应进入探测范围"
    # POST 搜索默认也剔除
    assert ("POST", any) and not any(m == "POST" for m, _ in methods), methods
    # 跳过原因有记录
    assert result.skipped_stateful


def test_crawl_allowlist_enables_post_search(lab_server):
    from app.scanner.crawler import crawl

    client = _client(lab_server)
    result = crawl(client, [f"{lab_server}/safety/demo"], client.scope,
                   depth=0, max_pages=1, allowlist=["/write/search"])
    client.close()
    assert any(t.method == "POST" and t.url.endswith("/write/search")
               for t in result.templates), [t.url for t in result.templates]


def test_crawl_allow_stateful_still_skips_credential_endpoints(lab_server):
    """勾选“允许写操作”也不能自动探测改角色/改密码类端点。"""
    from app.scanner.crawler import crawl

    client = _client(lab_server)
    result = crawl(client, [f"{lab_server}/safety/demo"], client.scope,
                   depth=0, max_pages=1, allow_stateful=True)
    client.close()

    urls = {t.url for t in result.templates}
    assert not any(u.endswith("/write/role") for u in urls), urls
    assert any("hard-denied" in s for s in result.skipped_stateful), result.skipped_stateful


# ---------------------------------------------------------------- 客户端防线
def test_http_client_blocks_write_endpoints(lab_server):
    _reset_writes(lab_server)
    client = _client(lab_server)
    with pytest.raises(StateChangingBlocked):
        client.request("POST", f"{lab_server}/write/add", data={"name": "x"})
    with pytest.raises(StateChangingBlocked):
        client.request("GET", f"{lab_server}/write/delete_get?id=1")
    assert client.blocked_stateful
    client.close()
    # 计数器必须仍是 0：请求根本没发出去
    assert not _write_counters(lab_server)


def test_http_client_blocks_credential_endpoint_even_when_stateful_allowed(lab_server):
    """block_stateful=False（允许写操作）时，凭据/权限端点仍被拦截。"""
    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=100, request_budget=20,
                        block_stateful=False)
    with pytest.raises(StateChangingBlocked):
        client.request("POST", f"{lab_server}/write/role", data={"role": "admin"})
    assert any("hard-denied" in s for s in client.blocked_stateful)
    client.close()


def test_http_client_credential_endpoint_can_be_explicitly_allowlisted(lab_server):
    """确需测试时，必须逐条路径显式放行，而不是整站放开。"""
    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=100, request_budget=20,
                        block_stateful=False,
                        allowed_stateful_prefixes=["/profile/password"])
    # 靶场没有该路由，返回 404 即可；关键是没有抛 StateChangingBlocked
    resp = client.request("POST", f"{lab_server}/profile/password",
                          data={"old_password": "a", "new_password": "b"})
    assert resp.status_code == 404
    client.close()


def test_http_client_allows_allowlisted_post(lab_server):
    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=100, request_budget=50,
                        allowed_stateful_prefixes=["/write/search"])
    resp = client.request("POST", f"{lab_server}/write/search", data={"q": "laptop"})
    assert resp.status_code == 200
    client.close()


# ---------------------------------------------------------------- 引擎防线
def _scan_point(client, url, param_name="q", method="GET"):
    from urllib.parse import parse_qsl, urlparse, urlunparse
    parsed = urlparse(url)
    params = [ParameterRef(name=k, location=ParamLocation.QUERY, original_value=v)
              for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    template = RequestTemplate(method=method,
                               url=urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", "")),
                               parameters=params)
    param = next((p for p in params if p.name == param_name), None)
    if param is None:
        param = ParameterRef(name=param_name, location=ParamLocation.QUERY, original_value="")
        template.parameters.append(param)
    baseline = collect_baseline(client, template, samples=1)
    plugin = get_plugin("sqli")
    ctx = ScanContext(task_id="t", target_scope=client.scope, request_template=template,
                      parameter=param, baseline=baseline, session=client, limits={},
                      cancel_signal=lambda: False, probe_prefix=param_name)
    return plugin.run(ctx)


def test_plugin_cannot_write_even_if_point_reaches_it(lab_server):
    """即使调用方硬塞了一个写操作输入点，插件也无法造成副作用。"""
    _reset_writes(lab_server)
    client = _client(lab_server)
    blocked = False
    try:
        _scan_point(client, f"{lab_server}/write/add?name=x", param_name="name")
    except StateChangingBlocked:
        blocked = True
    client.close()
    assert blocked, "写操作输入点应当在发出任何请求前被拦截"

    counters = _write_counters(lab_server)
    assert not any(k in counters for k in ("add", "delete", "role", "delete_get")), counters


# ---------------------------------------------------------------- 模块状态聚合
def test_module_status_not_poisoned_by_single_unsupported_point():
    """20 个点完成、1 个 upload 点不支持 → partial，而不是整块 unsupported。"""
    from app.scanner.engine import ScannerEngine
    from app.scanner.models import ModuleStatus, PluginResult

    engine = ScannerEngine(
        task_id="t", base_url="http://127.0.0.1:9", target_name="x",
        modules=["sqli"], entry_urls=[], inline_templates=[], limits={},
        scope=ScopeLimits(hosts=[("127.0.0.1", 9)], path_prefixes=["/"]),
        session_headers={}, browser_enabled=False,
    )
    res = PluginResult(module="sqli", points_total=21, points_done=20,
                       points_unsupported=1)
    engine._module_results["sqli"] = res
    assert engine._aggregate_status(res) == ModuleStatus.PARTIAL

    # 全部不支持 → unsupported
    res2 = PluginResult(module="sqli", points_total=1, points_done=0, points_unsupported=1)
    engine._module_results["sqli"] = res2
    assert engine._aggregate_status(res2) == ModuleStatus.UNSUPPORTED

    # 全部完成 → completed
    res3 = PluginResult(module="sqli", points_total=20, points_done=20)
    engine._module_results["sqli"] = res3
    assert engine._aggregate_status(res3) == ModuleStatus.COMPLETED
    engine.close()

# ---------------------------------------------------------------- 引擎端到端
def test_engine_end_to_end_never_writes(lab_server):
    """完整引擎链路（爬虫 + 插件）扫描含写表单的页面：不得产生任何写调用。"""
    from app.scanner.engine import ScannerEngine

    _reset_writes(lab_server)
    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])

    engine = ScannerEngine(
        task_id="safety-e2e",
        base_url=f"{lab_server}/safety/demo",
        target_name="lab",
        modules=["sqli"],
        entry_urls=[f"{lab_server}/safety/demo"],
        inline_templates=[],
        limits={"request_budget": 200, "rate_per_second": 100,
                "crawl_depth": 0, "crawl_max_pages": 1},
        scope=scope,
        session_headers={},
        browser_enabled=False,
    )
    outcome = engine.run()

    assert outcome.status == "completed", outcome.errors
    counters = _write_counters(lab_server)
    assert not any(k in counters for k in ("add", "delete", "role", "delete_get")), counters
    # 只读搜索表单仍然被测试到
    assert outcome.input_point_total >= 1
    # 跳过的写操作要有记录，便于报告说明覆盖范围
    assert outcome.skipped_stateful, outcome.unsupported
    engine.close()


def test_engine_allowlist_enables_readonly_post(lab_server):
    """显式放行 POST 只读搜索接口后，该接口会被正常测试。"""
    from app.scanner.engine import ScannerEngine

    _reset_writes(lab_server)
    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])

    template = {
        "method": "POST",
        "url": f"{lab_server}/write/search",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "body": "q=laptop",
        "content_type": "application/x-www-form-urlencoded",
        "parameters": [{"name": "q", "location": "form", "original_value": "laptop"}],
    }
    engine = ScannerEngine(
        task_id="safety-allow",
        base_url=lab_server,
        target_name="lab",
        modules=["sqli"],
        entry_urls=[],
        inline_templates=[template],
        limits={"request_budget": 100, "rate_per_second": 100,
                "allowed_stateful_paths": ["/write/search"]},
        scope=scope,
        session_headers={},
        browser_enabled=False,
    )
    outcome = engine.run()
    assert outcome.input_point_total == 1, outcome.unsupported
    assert _write_counters(lab_server).get("search", 0) >= 1
    engine.close()
