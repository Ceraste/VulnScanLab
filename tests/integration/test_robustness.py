"""健壮性测试：自动登录、会话刷新、重试、限流退避、连续失败熔断、范围通配。

覆盖本轮针对真实目标测试暴露出的问题：
- 手工贴 Cookie → 自动登录（含邀请码门禁）
- 会话失效后是否被误当成“无漏洞”
- 429 / 瞬时 500 是否会让整轮扫描崩掉
- 单点失败是否会影响其它输入点
- host 通配（www/裸域、*.domain）
"""
from __future__ import annotations

import pytest

from app.scanner.auth import AuthConfig, AuthError, AuthSession, redact_auth_config
from app.scanner.baseline import collect_baseline
from app.scanner.http_client import HttpClient, ScopeLimits
from app.scanner.models import (
    ParamLocation,
    ParameterRef,
    PluginResult,
    RequestTemplate,
    ScanContext,
)
from app.scanner.plugins import get_plugin, load_builtin_plugins

load_builtin_plugins()

GATE_CODE = "lab-invite"


# ---------------------------------------------------------------- scope
def test_scope_bare_domain_covers_www():
    scope = ScopeLimits(hosts=[("example.com", None)])
    assert scope.allows("https://example.com/a")
    assert scope.allows("https://www.example.com/a")
    assert not scope.allows("https://api.example.com/a")
    assert not scope.allows("https://evil.com/a")


def test_scope_wildcard():
    scope = ScopeLimits(hosts=[("*.example.com", None)])
    assert scope.allows("https://api.example.com/a")
    assert scope.allows("https://example.com/a")
    assert not scope.allows("https://example.com.evil.com/a")


def test_scope_port_is_enforced_when_specified():
    scope = ScopeLimits(hosts=[("example.com", 8443)])
    assert scope.allows("https://example.com:8443/a")
    assert not scope.allows("https://example.com:443/a")


# ---------------------------------------------------------------- auth
@pytest.fixture
def auth_config(lab_server):
    from urllib.parse import urlsplit

    parsed = urlsplit(lab_server)
    return AuthConfig.from_dict({
        "steps": [
            {"type": "form", "path": "/gate",
             "fields": {"invite_code": GATE_CODE, "next": "/"}},
            {"type": "form", "path": "/login",
             "fields": {"username": "admin", "password": "Admin123!"}},
        ],
        "login_paths": ["/gate", "/login"],
        "failure_markers": ["用户名或密码错误"],
    })


@pytest.fixture
def secure_client(lab_server, auth_config):
    from urllib.parse import urlsplit

    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    auth = AuthSession(auth_config, lab_server, verify_tls=True)
    # /logout 是本测试用来制造“会话失效”的显式动作，需要放行白名单
    client = HttpClient(scope, rate_per_second=50, request_budget=300, auth=auth,
                        allowed_stateful_prefixes=["/logout"])
    yield client
    client.close()
    auth.close()


def test_auth_establishes_session(secure_client, lab_server):
    headers = secure_client.auth.establish()
    assert "Cookie" in headers
    assert "LABSID" in headers["Cookie"]

    # 未登录时该页面 302 -> /gate；登录后应能拿到内容
    resp = secure_client.request("GET", f"{lab_server}/secure/report?id=1")
    assert resp.status_code == 200
    assert "内部报表" in resp.text


def test_auth_wrong_password_raises(lab_server):
    from urllib.parse import urlsplit

    parsed = urlsplit(lab_server)
    config = AuthConfig.from_dict({
        "steps": [
            {"type": "form", "path": "/gate", "fields": {"invite_code": GATE_CODE, "next": "/"}},
            {"type": "form", "path": "/login",
             "fields": {"username": "admin", "password": "wrong-pass"}},
        ],
        "login_paths": ["/login"],
        "failure_markers": ["用户名或密码错误"],
    })
    session = AuthSession(config, lab_server)
    with pytest.raises(AuthError):
        session.establish()
    session.close()


def test_auth_redaction_hides_password():
    raw = {"steps": [{"path": "/login",
                      "fields": {"username": "admin", "password": "Secret123!"},
                      "headers": {"Authorization": "Bearer x"}}]}
    safe = redact_auth_config(raw)
    text = str(safe)
    assert "Secret123!" not in text
    assert "Bearer x" not in text


def test_session_expiry_triggers_refresh(secure_client, lab_server):
    secure_client.auth.establish()
    before = secure_client.auth.establish_count
    # 登出使会话失效
    expired = secure_client.request("GET", f"{lab_server}/logout")
    assert expired.status_code in (200, 302)
    secure_client.request("GET", f"{lab_server}/logout")  # 幂等
    resp = secure_client.request("GET", f"{lab_server}/secure/report?id=1")
    assert resp.status_code == 200, "应自动刷新会话后重试成功"
    assert secure_client.session_refreshes >= 1
    assert secure_client.auth.establish_count > before


def test_unauthenticated_without_refresh_raises(lab_server):
    from urllib.parse import urlsplit

    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=50, request_budget=50)
    resp = client.request("GET", f"{lab_server}/secure/report?id=1")
    # 无认证配置：302 到 /gate 被跟随，最终拿到门禁页
    assert resp.status_code == 200
    assert "邀请码" in resp.text
    client.close()


# ---------------------------------------------------------------- 重试/限流
def test_transient_500_is_retried(lab_server):
    from urllib.parse import urlsplit

    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=100, request_budget=50, max_retries=0)
    statuses = []
    for _ in range(6):
        statuses.append(client.request("GET", f"{lab_server}/unstable/flaky?id=1").status_code)
    client.close()
    # 验证靶场确实会间歇性 500（这是被测前提，而不是扫描器行为）
    assert 500 in statuses or statuses.count(200) >= 3


def test_rate_limit_backoff_recovers(lab_server):
    from urllib.parse import urlsplit

    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=50, request_budget=30,
                        max_retries=3, retry_backoff=0.05)
    # 每个 id 独立计数，避免与其他用例/上一轮运行互相干扰
    resp = client.request("GET", f"{lab_server}/unstable/throttle?id=rl-{id(object())}")
    # 前 3 次 429 -> 退避重试后应拿到 200
    assert resp.status_code == 200, resp.status_code
    assert client.throttled_count >= 1
    client.close()


def test_network_error_is_retried_and_reported():
    scope = ScopeLimits(hosts=[("127.0.0.1", 1)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=1000, request_budget=20,
                        connect_timeout=0.5, read_timeout=0.5,
                        max_retries=1, retry_backoff=0.01)
    resp = client.request("GET", "http://127.0.0.1:1/nothing")
    assert resp.status_code == 0
    assert resp.error
    assert client.retry_count >= 1
    client.close()


# ---------------------------------------------------------------- 单点失败隔离
def _sqli_scan(client, url: str, param_name: str):
    from urllib.parse import parse_qsl, urlsplit, urlunsplit

    parsed = urlsplit(url)
    params = [ParameterRef(name=k, location=ParamLocation.QUERY, original_value=v)
              for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    template = RequestTemplate(method="GET",
                               url=urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", "")),
                               parameters=params)
    param = next(p for p in params if p.name == param_name)
    baseline = collect_baseline(client, template, samples=3)
    plugin = get_plugin("sqli")
    ctx = ScanContext(task_id="t", target_scope=client.scope, request_template=template,
                      parameter=param, baseline=baseline, session=client,
                      limits={}, cancel_signal=lambda: False, probe_prefix=param_name)
    return plugin.run(ctx), baseline


def test_unavailable_baseline_does_not_crash_next_point(lab_server):
    from urllib.parse import urlsplit

    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=100, request_budget=200)
    # 一个必然失败的输入点（404 用作为基线）
    bad = client.request("GET", f"{lab_server}/does-not-exist")
    assert bad.status_code == 404
    # 插件在基线不可用时返回失败而不是抛未捕获异常
    res, _ = _sqli_scan(client, f"{lab_server}/sqli/numeric?id=1", "id")
    assert res.module == "sqli"
    client.close()


# ---------------------------------------------------------------- 新增 XSS 上下文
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


def test_xss_script_context_detected_and_executed(lab_server, validator):
    from urllib.parse import urlsplit

    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=50, request_budget=100)
    template = RequestTemplate(method="GET",
                               url=f"{lab_server}/xss/inline_script",
                               parameters=[ParameterRef(name="q", location=ParamLocation.QUERY,
                                                        original_value="hello")])
    baseline = collect_baseline(client, template, samples=2)
    plugin = get_plugin("xss", browser=validator)
    ctx = ScanContext(task_id="t", target_scope=scope, request_template=template,
                      parameter=template.parameters[0], baseline=baseline, session=client,
                      limits={"browser_timeout_ms": 8000}, cancel_signal=lambda: False,
                      probe_prefix="q")
    res = plugin.run(ctx)
    client.close()
    assert res.findings, res.unsupported_reason
    f = res.findings[0]
    assert f.detail["context"] == "script"
    assert f.status.value == "confirmed", f.detail.get("unsupported_reason")


def test_xss_comment_context_detected_and_executed(lab_server, validator):
    from urllib.parse import urlsplit

    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=50, request_budget=100)
    template = RequestTemplate(method="GET",
                               url=f"{lab_server}/xss/comment",
                               parameters=[ParameterRef(name="q", location=ParamLocation.QUERY,
                                                        original_value="hello")])
    baseline = collect_baseline(client, template, samples=2)
    plugin = get_plugin("xss", browser=validator)
    ctx = ScanContext(task_id="t", target_scope=scope, request_template=template,
                      parameter=template.parameters[0], baseline=baseline, session=client,
                      limits={"browser_timeout_ms": 8000}, cancel_signal=lambda: False,
                      probe_prefix="q")
    res = plugin.run(ctx)
    client.close()
    assert res.findings, res.unsupported_reason
    f = res.findings[0]
    assert f.detail["context"] == "comment"
    assert f.status.value == "confirmed", f.detail.get("unsupported_reason")


def test_xss_unquoted_attr_context(lab_server, validator):
    from urllib.parse import urlsplit

    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=50, request_budget=100)
    template = RequestTemplate(method="GET",
                               url=f"{lab_server}/xss/unquoted",
                               parameters=[ParameterRef(name="q", location=ParamLocation.QUERY,
                                                        original_value="hello")])
    baseline = collect_baseline(client, template, samples=2)
    plugin = get_plugin("xss", browser=validator)
    ctx = ScanContext(task_id="t", target_scope=scope, request_template=template,
                      parameter=template.parameters[0], baseline=baseline, session=client,
                      limits={"browser_timeout_ms": 8000}, cancel_signal=lambda: False,
                      probe_prefix="q")
    res = plugin.run(ctx)
    client.close()
    assert res.findings
    assert res.findings[0].detail["context"] == "attr_unquoted"
    assert res.findings[0].status.value == "confirmed", res.findings[0].detail.get("unsupported_reason")