"""带浏览器的 XSS 插件端到端测试：验证“确认 / 线索 / 不报告”三档分级。

这些用例对应 md 9.1 的 XSS-01..XSS-06。
"""
from __future__ import annotations

import os

import pytest

from app.scanner.baseline import collect_baseline
from app.scanner.http_client import HttpClient, ScopeLimits
from app.scanner.models import ParamLocation, ParameterRef, RequestTemplate, ScanContext
from app.scanner.plugins import get_plugin, load_builtin_plugins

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
    # 后端允许列表：POST 回显接口是只读的，测试里显式放行（模拟用户显式启用）
    c = HttpClient(scope, rate_per_second=50, request_budget=200,
                   allowed_stateful_prefixes=["/form/post_reflect_submit"])
    yield c
    c.close()


def _scan(client, validator, url: str, param_name: str, original: str = "hello",
          post: bool = False, form_page: str = ""):
    from urllib.parse import parse_qsl, urlsplit, urlunsplit

    parsed = urlsplit(url)
    if post:
        body = f"{param_name}={original}"
        template = RequestTemplate(
            method="POST",
            url=urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", "")),
            body=body,
            content_type="application/x-www-form-urlencoded",
            parameters=[ParameterRef(name=param_name, location=ParamLocation.FORM, original_value=original)],
            source_url=form_page,
        )
        param = template.parameters[0]
    else:
        params = [ParameterRef(name=k, location=ParamLocation.QUERY, original_value=v)
                  for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
        template = RequestTemplate(
            method="GET",
            url=urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", "")),
            parameters=params,
        )
        param = next(p for p in params if p.name == param_name)

    baseline = collect_baseline(client, template, samples=2)
    plugin = get_plugin("xss", browser=validator)
    ctx = ScanContext(
        task_id="test",
        target_scope=client.scope,
        request_template=template,
        parameter=param,
        baseline=baseline,
        session=client,
        limits={"browser_timeout_ms": 8000},
        cancel_signal=lambda: False,
        probe_prefix=f"{param.location.value}-{param.name}",
    )
    return plugin.run(ctx)


def test_xss01_html_text_confirmed(client, validator, lab_server):
    res = _scan(client, validator, f"{lab_server}/xss/reflect?q=hello", "q")
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, [(f.rule_id, f.status.value) for f in res.findings]
    assert confirmed[0].rule_id == "xss.reflected_executed"
    assert confirmed[0].detail["context"] == "html_text"


def test_xss02_double_quoted_attr_confirmed(client, validator, lab_server):
    res = _scan(client, validator, f"{lab_server}/xss/attr?q=hello", "q")
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, [(f.rule_id, f.detail.get("context")) for f in res.findings]
    assert confirmed[0].detail["context"] == "attr_double_quoted"


def test_xss02_post_form_confirmed(client, validator, lab_server):
    res = _scan(client, validator, f"{lab_server}/form/post_reflect_submit", "nick",
                original="guest", post=True,
                form_page=f"{lab_server}/form/post_reflect")
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, [(f.rule_id, f.detail.get("context"), f.detail.get("unsupported_reason"))
                       for f in res.findings]


def test_xss03_encoded_output_not_reported(client, validator, lab_server):
    res = _scan(client, validator, f"{lab_server}/xss/fixed?q=hello", "q")
    assert not res.findings, [(f.rule_id, f.status.value) for f in res.findings]


def test_xss04_json_reflection_not_reported(client, validator, lab_server):
    res = _scan(client, validator, f"{lab_server}/xss/json?q=hello", "q")
    assert not res.findings


def test_xss05_csp_blocks_but_lead_recorded(client, validator, lab_server):
    res = _scan(client, validator, f"{lab_server}/xss/csp?q=hello", "q")
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert not confirmed, "CSP 页面不应确认执行"
    if res.findings:
        f = res.findings[0]
        assert f.status.value == "lead"
        assert f.detail["csp"], "必须记录 CSP 头"
        assert f.detail["unsupported_reason"]


def test_xss06_existing_scripts_not_evidence(client, validator, lab_server):
    # 页面本身有脚本/弹窗，但输入已编码；不得因既有脚本确认
    res = _scan(client, validator, f"{lab_server}/xss/script?q=hello", "q")
    assert not [f for f in res.findings if f.status.value == "confirmed"]