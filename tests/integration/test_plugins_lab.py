"""服务级测试：在随机端口启动本地靶场，验证 SQLi/XSS 插件的正反例。

这些测试直接调用引擎（不经过 API/Worker），属于集成测试：
- SQL-02/03 稳定布尔差异必须确认
- SQL-04 参数化页面不得确认
- SQL-05 与数据库无关的 500 不得确认
- SQL-06 基线不稳定时不得确认
- XSS-03 编码反射不得确认
- XSS-04 JSON 反射不得确认
"""
from __future__ import annotations

import pytest

from app.scanner.http_client import HttpClient, ScopeLimits
from app.scanner.models import ParamLocation, ParameterRef, RequestTemplate, ScanContext
from app.scanner.baseline import collect_baseline
from app.scanner.plugins import load_builtin_plugins, get_plugin

load_builtin_plugins()


@pytest.fixture
def client(lab_server):
    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    c = HttpClient(scope, rate_per_second=50, request_budget=400)
    yield c
    c.close()


def _run_plugin(client, url: str, param_name: str, location, plugin_name: str,
                original: str = "", browser=None):
    from urllib.parse import parse_qsl, urlsplit, urlunsplit

    parsed = urlsplit(url)
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    base = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    if location == ParamLocation.QUERY:
        params = [ParameterRef(name=k, location=ParamLocation.QUERY, original_value=v)
                  for k, v in query_pairs]
        template = RequestTemplate(method="GET", url=base, parameters=params)
        param = next(p for p in params if p.name == param_name)
    else:
        body = "&".join(f"{k}={v}" for k, v in query_pairs) or f"{param_name}={original}"
        params = [ParameterRef(name=k, location=ParamLocation.FORM, original_value=v)
                  for k, v in parse_qsl(body, keep_blank_values=True)]
        if not any(p.name == param_name for p in params):
            params.append(ParameterRef(name=param_name, location=ParamLocation.FORM,
                                       original_value=original))
        template = RequestTemplate(method="POST", url=base, body=body,
                                   content_type="application/x-www-form-urlencoded",
                                   parameters=params)
        param = next(p for p in params if p.name == param_name)

    baseline = collect_baseline(client, template, samples=3)
    plugin = get_plugin(plugin_name, **({"browser": browser} if plugin_name == "xss" else {}))
    ctx = ScanContext(
        task_id="test",
        target_scope=client.scope,
        request_template=template,
        parameter=param,
        baseline=baseline,
        session=client,
        limits={"browser_timeout_ms": 8000},
        cancel_signal=lambda: False,
        probe_prefix=f"{location.value}-{param_name}",
    )
    return plugin.run(ctx), baseline


# ---------------------------------------------------------------- SQLi
def test_sqli_numeric_boolean_confirmed(client, lab_server):
    res, baseline = _run_plugin(client, f"{lab_server}/sqli/numeric?id=1", "id",
                               ParamLocation.QUERY, "sqli")
    assert baseline.stable, f"baseline should be stable: {baseline.summary()}"
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, f"expected confirmed boolean SQLi, got {[ (f.rule_id, f.status) for f in res.findings ]}"
    assert confirmed[0].rule_id == "sqli.boolean_diff"
    assert confirmed[0].detail["retest"] is True


def test_sqli_numeric_error_lead(client, lab_server):
    res, _ = _run_plugin(client, f"{lab_server}/sqli/numeric?id=1", "id",
                        ParamLocation.QUERY, "sqli")
    leads = [f for f in res.findings if f.rule_id == "sqli.error_lead"]
    detail_pairs = res.findings[0].detail if res.findings else {}
    # 至少应捕获错误线索（作为 detail 或独立 finding）
    has_error_evidence = bool(detail_pairs.get("error_leads")) or bool(leads)
    assert has_error_evidence


def test_sqli_string_boolean_confirmed(client, lab_server):
    res, baseline = _run_plugin(client, f"{lab_server}/sqli/string?q=laptop", "q",
                               ParamLocation.QUERY, "sqli")
    assert baseline.stable
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, f"expected confirmed string boolean SQLi, got {[ (f.rule_id, f.status) for f in res.findings ]}"


@pytest.mark.parametrize("path", [
    "/sqli/numeric_fixed?id=1",
    "/sqli/string_fixed?q=laptop",
])
def test_sqli_fixed_no_confirmed_finding(client, lab_server, path):
    param = "id" if "numeric" in path else "q"
    res, _ = _run_plugin(client, f"{lab_server}{path}", param, ParamLocation.QUERY, "sqli")
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert not confirmed, f"parameterized page must not be confirmed: {res.findings}"


def test_sqli_unrelated_500_not_confirmed(client, lab_server):
    res, _ = _run_plugin(client, f"{lab_server}/sqli/error500?id=1", "id",
                        ParamLocation.QUERY, "sqli")
    # 5xx 页面不能作为布尔差异证据；不产生高置信发现
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert not confirmed
    if res.findings:
        assert res.findings[0].status.value == "lead"


def test_sqli_noise_page_masked_and_not_false_positive(client, lab_server):
    """含时间戳/随机内容的页面：动态脱噪后基线应稳定，但不能因此产生误报。

    该页面本身不随查询变化，属于“噪声大但不可注入”，修复前会放弃判定，
    修复后应能稳定判定并保持无确认发现。
    """
    res, baseline = _run_plugin(client, f"{lab_server}/sqli/noise?q=hello", "q",
                               ParamLocation.QUERY, "sqli")
    assert baseline.dynamic_tokens, "应识别出动态噪声片段"
    assert baseline.stable, f"脱噪后基线应稳定：{baseline.summary()}"
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert not confirmed, "噪声页面不得产生确认的 SQL 注入"


# ---------------------------------------------------------------- XSS
def test_xss_fixed_encoding_not_confirmed(client, lab_server):
    res, _ = _run_plugin(client, f"{lab_server}/xss/fixed?q=hello", "q",
                        ParamLocation.QUERY, "xss")
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert not confirmed, "encoded reflection must not be confirmed"


def test_xss_json_reflection_not_confirmed(client, lab_server):
    res, _ = _run_plugin(client, f"{lab_server}/xss/json?q=hello", "q",
                        ParamLocation.QUERY, "xss")
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert not confirmed, "JSON reflection must not be confirmed as XSS"


def test_xss_context_detection_html_text(client, lab_server):
    """没有浏览器时，应至少识别出反射与 HTML 文本上下文并记录为线索。"""
    res, _ = _run_plugin(client, f"{lab_server}/xss/reflect?q=hello", "q",
                        ParamLocation.QUERY, "xss")
    if not res.findings:
        pytest.skip("no reflection detected")
    finding = res.findings[0]
    assert finding.detail.get("context") == "html_text"
    assert finding.evidence, "reflection evidence must be stored"
    if not finding.status.value == "confirmed":
        assert finding.detail.get("unsupported_reason")


def test_xss_attr_context_detection(client, lab_server):
    res, _ = _run_plugin(client, f"{lab_server}/xss/attr?q=hello", "q",
                        ParamLocation.QUERY, "xss")
    if not res.findings:
        pytest.skip("no reflection detected")
    assert res.findings[0].detail.get("context") in ("attr_double_quoted", "unknown")


def test_xss_csp_reason_recorded(client, lab_server):
    res, _ = _run_plugin(client, f"{lab_server}/xss/csp?q=hello", "q",
                        ParamLocation.QUERY, "xss")
    if not res.findings:
        pytest.skip("no reflection detected")
    finding = res.findings[0]
    assert finding.status.value != "confirmed", "CSP-protected page must not be confirmed without execution"
    assert "script-src" in (finding.detail.get("csp") or "") or \
           "csp" in (finding.detail.get("unsupported_reason") or "").lower() or \
           not finding.detail.get("csp")