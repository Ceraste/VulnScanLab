"""XSS 上下文覆盖测试：新增上下文、多处反射、DOM 线索、存储型、CSP 解析。"""
from __future__ import annotations

import os

import pytest

from app.scanner.baseline import collect_baseline
from app.scanner.http_client import HttpClient, ScopeLimits
from app.scanner.models import ParamLocation, ParameterRef, RequestTemplate, ScanContext
from app.scanner.plugins import get_plugin, load_builtin_plugins
from app.scanner.plugins.xss import csp_inline_reason, detect_encoding, parse_csp

load_builtin_plugins()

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
    c = HttpClient(scope, rate_per_second=50, request_budget=300,
                   allowed_stateful_prefixes=["/stored/submit"])
    yield c
    c.close()


def _scan(client, validator, url, param_name, *, method="GET", limits=None, source_url=""):
    from urllib.parse import parse_qsl, urlsplit, urlunsplit
    parsed = urlsplit(url)
    if method == "POST":
        template = RequestTemplate(
            method="POST", url=urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", "")),
            body=f"{param_name}=hello", content_type="application/x-www-form-urlencoded",
            parameters=[ParameterRef(name=param_name, location=ParamLocation.FORM,
                                     original_value="hello")],
            source_url=source_url,
        )
        param = template.parameters[0]
    else:
        params = [ParameterRef(name=k, location=ParamLocation.QUERY, original_value=v)
                  for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
        template = RequestTemplate(
            method="GET", url=urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", "")),
            parameters=params)
        param = next(p for p in params if p.name == param_name)
    baseline = collect_baseline(client, template, samples=2)
    plugin = get_plugin("xss", browser=validator)
    ctx = ScanContext(task_id="t", target_scope=client.scope, request_template=template,
                      parameter=param, baseline=baseline, session=client,
                      limits=limits or {"browser_timeout_ms": 8000},
                      cancel_signal=lambda: False, probe_prefix=param_name)
    return plugin.run(ctx)


@pytest.mark.parametrize("path,expected_ctx", [
    ("/xss/textarea", "textarea"),
    ("/xss/title", "title"),
    ("/xss/json_script", "script_json"),
    ("/xss/event", "event_handler_double_quoted"),
    ("/xss/srcdoc", "srcdoc"),
])
def test_new_contexts_confirmed(client, validator, lab_server, path, expected_ctx):
    res = _scan(client, validator, f"{lab_server}{path}?q=hello", "q")
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, [(f.rule_id, f.detail.get("context"), f.detail.get("unsupported_reason"))
                       for f in res.findings]
    assert expected_ctx in confirmed[0].detail.get("contexts", []), confirmed[0].detail.get("contexts")


def test_multiple_reflection_points_are_all_tested(client, validator, lab_server):
    """第一个反射点在 <template> 内不执行，第二个在正文可执行：必须遍历全部反射点。"""
    res = _scan(client, validator, f"{lab_server}/xss/multi?q=hello", "q")
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, [(f.rule_id, f.detail.get("contexts"), f.detail.get("unsupported_reason"))
                       for f in res.findings]
    assert len(confirmed[0].detail.get("contexts", [])) >= 2


def test_dom_hint_when_value_only_in_script(client, validator, lab_server):
    res = _scan(client, validator, f"{lab_server}/xss/dom?keyword=hello", "keyword")
    assert res.findings, "应给出 DOM 线索"
    f = res.findings[0]
    assert f.rule_id == "xss.dom_lead"
    assert f.status.value == "lead"


def test_stored_xss_opt_in(client, validator, lab_server):
    res = _scan(client, validator, f"{lab_server}/stored/submit", "content", method="POST",
                source_url=f"{lab_server}/stored/list",
                limits={"browser_timeout_ms": 8000, "xss_stored": True,
                        "xss_stored_read_path": f"{lab_server}/stored/list"})
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, [(f.rule_id, f.status.value, f.detail.get("unsupported_reason"))
                       for f in res.findings]
    assert confirmed[0].rule_id == "xss.stored_executed"


def test_stored_disabled_by_default(client, validator, lab_server):
    res = _scan(client, validator, f"{lab_server}/stored/submit", "content", method="POST",
                source_url=f"{lab_server}/stored/list")
    assert not [f for f in res.findings if f.status.value == "confirmed"]


def test_csp_analysis_reported(client, validator, lab_server):
    res = _scan(client, validator, f"{lab_server}/xss/csp?q=hello", "q")
    leads = [f for f in res.findings if f.status.value == "lead"]
    assert leads, [(f.rule_id, f.status.value) for f in res.findings]
    detail = leads[0].detail
    assert detail.get("csp")
    assert detail.get("csp_analysis"), detail


def test_csp_helpers():
    header = "default-src 'self'; script-src 'self' https://cdn.example"
    directives = parse_csp(header)
    assert directives["script-src"] == ["'self'", "https://cdn.example"]
    assert "unsafe-inline" in csp_inline_reason(header)
    assert csp_inline_reason("script-src 'self' 'unsafe-inline'") == ""
    assert csp_inline_reason("") == ""

    payload = '<script>__vulnscan_report("t")</script>'
    encoded = "&lt;script&gt;__vulnscan_report(&quot;t&quot;)&lt;/script&gt;"
    notes = detect_encoding(payload, encoded)
    assert any("html_entity" in n for n in notes), notes

def test_dom_sink_confirmed_with_browser(client, validator, lab_server):
    """参数经前端脚本流入 innerHTML：应通过 Sink Hook 取得运行时证据。"""
    res = _scan(client, validator, f"{lab_server}/xss/dom_inner?keyword=hello", "keyword",
                limits={"browser_timeout_ms": 8000, "xss_dom": True})
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, [(f.rule_id, f.status.value, f.detail.get("unsupported_reason"))
                       for f in res.findings]
    f = confirmed[0]
    assert f.rule_id in ("xss.dom_sink", "xss.dom_executed")
    assert f.detail.get("sinks"), f.detail
