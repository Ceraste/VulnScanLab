"""新增三类模块测试：SSRF（回调）、文件上传（类型策略）、CSRF（状态变更）。"""
from __future__ import annotations

import pytest

from app.scanner.baseline import BaselineSample
from app.scanner.callback import CallbackServer
from app.scanner.http_client import HttpClient, ScopeLimits
from app.scanner.models import (
    ModuleStatus,
    ParamLocation,
    ParameterRef,
    RequestTemplate,
    ScanContext,
)
from app.scanner.plugins import get_plugin, load_builtin_plugins

load_builtin_plugins()


def _client(lab_server, allowlist=()):
    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    return HttpClient(scope, rate_per_second=100, request_budget=300,
                      allowed_stateful_prefixes=list(allowlist))


def _ctx(client, template, param, limits=None):
    return ScanContext(task_id="t", target_scope=client.scope, request_template=template,
                       parameter=param, baseline=BaselineSample(), session=client,
                       limits=limits or {}, cancel_signal=lambda: False, probe_prefix=param.name)


# ---------------------------------------------------------------- SSRF
@pytest.fixture
def callback():
    server = CallbackServer()
    yield server
    server.stop()


def test_ssrf_callback_confirmed(lab_server, callback):
    client = _client(lab_server)
    template = RequestTemplate(
        method="GET", url=f"{lab_server}/ssrf/fetch",
        parameters=[ParameterRef(name="url", location=ParamLocation.QUERY,
                                 original_value="http://127.0.0.1:5000/")])
    plugin = get_plugin("ssrf", callback=callback)
    res = plugin.run(_ctx(client, template, template.parameters[0],
                          limits={"ssrf_wait_seconds": 2}))
    client.close()
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, res.unsupported_reason
    assert confirmed[0].rule_id == "ssrf.callback"
    assert confirmed[0].detail["token"]


def test_ssrf_blocked_endpoint_not_confirmed(lab_server, callback):
    client = _client(lab_server)
    template = RequestTemplate(
        method="GET", url=f"{lab_server}/ssrf/safe",
        parameters=[ParameterRef(name="url", location=ParamLocation.QUERY,
                                 original_value="http://127.0.0.1:5000/")])
    plugin = get_plugin("ssrf", callback=callback)
    res = plugin.run(_ctx(client, template, template.parameters[0],
                          limits={"ssrf_wait_seconds": 1}))
    client.close()
    assert not [f for f in res.findings if f.status.value == "confirmed"]
    assert res.unsupported_reason


def test_ssrf_skips_non_url_parameter(lab_server, callback):
    client = _client(lab_server)
    template = RequestTemplate(
        method="GET", url=f"{lab_server}/sqli/string",
        parameters=[ParameterRef(name="q", location=ParamLocation.QUERY, original_value="laptop")])
    plugin = get_plugin("ssrf", callback=callback)
    res = plugin.run(_ctx(client, template, template.parameters[0]))
    client.close()
    assert res.status == ModuleStatus.UNSUPPORTED
    assert res.requests_made == 0


def test_ssrf_remote_target_unsupported(callback):
    client = _client("http://127.0.0.1:9")
    template = RequestTemplate(
        method="GET", url="https://example.com/fetch",
        parameters=[ParameterRef(name="url", location=ParamLocation.QUERY,
                                 original_value="http://x/")])
    plugin = get_plugin("ssrf", callback=callback)
    res = plugin.run(_ctx(client, template, template.parameters[0]))
    client.close()
    assert res.status == ModuleStatus.UNSUPPORTED
    assert "回环" in res.unsupported_reason


# ---------------------------------------------------------------- 文件上传
def _upload_template(lab_server, path="/upload_weak"):
    return RequestTemplate(
        method="POST", url=f"{lab_server}{path}",
        content_type="multipart/form-data",
        parameters=[ParameterRef(name="file", location=ParamLocation.UPLOAD, original_value="")],
    )


def test_upload_type_bypass_confirmed(lab_server):
    client = _client(lab_server, allowlist=["/upload_weak", "/upload/delete"])
    template = _upload_template(lab_server)
    plugin = get_plugin("upload")
    res = plugin.run(_ctx(client, template, template.parameters[0], limits={
        "upload": {
            "allowed_extensions": [".png"],
            "blocked_extensions": [".php", ".jsp"],
            "result_url_template": f"{lab_server}/uploads/{{name}}",
            "cleanup_url_template": f"{lab_server}/upload/delete?name={{name}}",
        }
    }))
    client.close()
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, res.unsupported_reason
    assert confirmed[0].rule_id == "upload.type_bypass"
    assert confirmed[0].detail["retrievable"] is True


def test_upload_strict_policy_not_reported(lab_server):
    client = _client(lab_server, allowlist=["/upload"])
    template = _upload_template(lab_server, "/upload")
    plugin = get_plugin("upload")
    res = plugin.run(_ctx(client, template, template.parameters[0], limits={
        "upload": {"allowed_extensions": [".png"], "blocked_extensions": [".php"]}
    }))
    client.close()
    assert not [f for f in res.findings if f.status.value == "confirmed"]


def test_upload_requires_policy_config(lab_server):
    client = _client(lab_server, allowlist=["/upload_weak"])
    template = _upload_template(lab_server)
    plugin = get_plugin("upload")
    res = plugin.run(_ctx(client, template, template.parameters[0]))
    client.close()
    assert res.status == ModuleStatus.UNSUPPORTED
    assert "allowed_extensions" in res.unsupported_reason


# ---------------------------------------------------------------- CSRF
def _csrf_template(lab_server, path, token_field=None):
    params = [ParameterRef(name="email", location=ParamLocation.FORM,
                           original_value="admin@lab.local")]
    if token_field:
        params.append(ParameterRef(name=token_field, location=ParamLocation.FORM,
                                   original_value="lab-token"))
    return RequestTemplate(method="POST", url=f"{lab_server}{path}",
                           content_type="application/x-www-form-urlencoded",
                           parameters=params)


def test_csrf_state_change_confirmed(lab_server):
    import httpx
    httpx.get(f"{lab_server}/account/reset", trust_env=False, timeout=10)
    client = _client(lab_server, allowlist=["/account/email"])
    template = _csrf_template(lab_server, "/account/email")
    plugin = get_plugin("csrf")
    res = plugin.run(_ctx(client, template, template.parameters[0], limits={
        "csrf": {"read_url": f"{lab_server}/account", "probe_field": "email",
                 "restore_value": "admin@lab.local"}
    }))
    client.close()
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, res.unsupported_reason
    assert confirmed[0].rule_id == "csrf.state_change"
    assert confirmed[0].detail["restored"] is True
    after = httpx.get(f"{lab_server}/account", trust_env=False, timeout=10).text
    assert "admin@lab.local" in after


def test_csrf_protected_endpoint_not_confirmed(lab_server):
    import httpx
    httpx.get(f"{lab_server}/account/reset", trust_env=False, timeout=10)
    client = _client(lab_server, allowlist=["/account/email_protected"])
    template = _csrf_template(lab_server, "/account/email_protected", token_field="csrf_token")
    plugin = get_plugin("csrf")
    res = plugin.run(_ctx(client, template, template.parameters[0], limits={
        "csrf": {"read_url": f"{lab_server}/account", "probe_field": "email",
                 "token_field": "csrf_token"}
    }))
    client.close()
    assert not [f for f in res.findings if f.status.value == "confirmed"]
    after = httpx.get(f"{lab_server}/account", trust_env=False, timeout=10).text
    assert "admin@lab.local" in after


def test_csrf_requires_config(lab_server):
    client = _client(lab_server, allowlist=["/account/email"])
    template = _csrf_template(lab_server, "/account/email")
    plugin = get_plugin("csrf")
    res = plugin.run(_ctx(client, template, template.parameters[0]))
    client.close()
    assert res.status == ModuleStatus.UNSUPPORTED
    assert "read_url" in res.unsupported_reason

# ---------------------------------------------------------------- 引擎接线
def test_engine_ssrf_end_to_end(lab_server):
    """验证引擎会把回调服务交给插件，并完成一次真实确认。"""
    from app.scanner.engine import ScannerEngine

    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    engine = ScannerEngine(
        task_id="ssrf-e2e", base_url=f"{lab_server}/ssrf/fetch", target_name="lab",
        modules=["ssrf"], entry_urls=[f"{lab_server}/ssrf/fetch"], inline_templates=[],
        limits={"request_budget": 100, "rate_per_second": 50, "crawl_depth": 0,
                "crawl_max_pages": 1, "ssrf_wait_seconds": 2},
        scope=scope, session_headers={}, browser_enabled=False,
    )
    outcome = engine.run()
    engine.close()
    assert outcome.status == "completed", outcome.errors
    confirmed = [f for f in outcome.findings if f.status.value == "confirmed"]
    assert confirmed, outcome.unsupported
    assert confirmed[0].category == "ssrf"


def test_engine_upload_requires_allowlist(lab_server):
    """写操作未被放行时，引擎应跳过该输入点并记录原因，而不是偷偷提交。"""
    from app.scanner.engine import ScannerEngine

    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    # 上传接口不会被爬虫采集（路径含 upload），必须显式提供模板
    template = {
        "method": "POST",
        "url": f"{lab_server}/upload_weak",
        "headers": {},
        "body": "",
        "content_type": "multipart/form-data",
        "parameters": [{"name": "file", "location": "upload", "original_value": ""}],
    }
    engine = ScannerEngine(
        task_id="upload-e2e", base_url=f"{lab_server}/upload_weak", target_name="lab",
        modules=["upload"], entry_urls=[], inline_templates=[template],
        limits={"request_budget": 50, "rate_per_second": 50, "crawl_depth": 0,
                "crawl_max_pages": 1,
                "upload": {"allowed_extensions": [".png"], "blocked_extensions": [".php"]}},
        scope=scope, session_headers={}, browser_enabled=False,
    )
    outcome = engine.run()
    engine.close()
    assert outcome.status == "completed"
    assert not outcome.findings
    assert outcome.skipped_stateful, "写操作应被拦截并记录"


def test_csrf_samesite_lax_downgrades_to_lead(lab_server):
    """SameSite=Lax 时，HTTP 层能改状态也只能给线索（真实浏览器跨站不带 Cookie）。"""
    import httpx
    httpx.get(f"{lab_server}/account/reset", trust_env=False, timeout=10)
    client = _client(lab_server, allowlist=["/account/email"])
    template = _csrf_template(lab_server, "/account/email")
    plugin = get_plugin("csrf")
    res = plugin.run(_ctx(client, template, template.parameters[0], limits={
        "csrf": {"read_url": f"{lab_server}/account", "probe_field": "email",
                 "restore_value": "admin@lab.local", "cookie_samesite": "lax"}
    }))
    client.close()
    assert not [f for f in res.findings if f.status.value == "confirmed"]
    leads = [f for f in res.findings if f.status.value == "lead"]
    assert leads and "SameSite" in leads[0].detail.get("unsupported_reason", "")


def test_csrf_cookie_without_samesite_downgrades_to_lead(lab_server):
    """会话 Cookie 未声明 SameSite 时，浏览器默认 Lax，不能判成可利用的 CSRF。"""
    import httpx
    from urllib.parse import urlsplit

    httpx.get(f"{lab_server}/account/reset", trust_env=False, timeout=10)
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    client = HttpClient(scope, rate_per_second=100, request_budget=300,
                        allowed_stateful_prefixes=["/account/email"],
                        session_headers={"Cookie": "LABSID=test-session"})
    template = _csrf_template(lab_server, "/account/email")
    res = get_plugin("csrf").run(_ctx(client, template, template.parameters[0], limits={
        "csrf": {"read_url": f"{lab_server}/account", "probe_field": "email"}
    }))
    client.close()
    assert not [f for f in res.findings if f.status.value == "confirmed"]
    leads = [f for f in res.findings if f.status.value == "lead"]
    assert leads and "SameSite" in leads[0].detail.get("unsupported_reason", "")


# ---------------------------------------------------------------- OOB provider
def test_build_oob_provider_selects_remote(monkeypatch):
    from app.scanner.callback import (LocalOOBProvider, RemoteOOBProvider,
                                      build_oob_provider)

    remote = build_oob_provider({"base_url": "https://oob.example"})
    assert isinstance(remote, RemoteOOBProvider)
    assert remote.url_for("tok") == "https://oob.example/c/tok"
    assert not remote.verifiable  # 没配 poll_url 时无法确认

    local = build_oob_provider({})
    assert isinstance(local, LocalOOBProvider)
    local.close()


def test_remote_oob_provider_polls_hits():
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from app.scanner.callback import RemoteOOBProvider

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = json.dumps({"hits": [
                {"token": "tok1", "client": "9.9.9.9", "path": "/c/tok1",
                 "user_agent": "curl/8"}
            ]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # noqa: A003
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        provider = RemoteOOBProvider("http://127.0.0.1:%d" % port,
                                     poll_url="http://127.0.0.1:%d/poll" % port)
        events = provider.wait_for("tok1", timeout=2)
        assert events and events[0].client == "9.9.9.9"
        assert events[0].headers.get("user-agent") == "curl/8"
    finally:
        server.shutdown()
        server.server_close()
