"""SQL 注入上下文覆盖测试：引号包裹数字、排序参数、时间盲注。"""
from __future__ import annotations

import pytest

from app.scanner.baseline import collect_baseline
from app.scanner.http_client import HttpClient, ScopeLimits
from app.scanner.models import ParamLocation, ParameterRef, RequestTemplate, ScanContext
from app.scanner.plugins import get_plugin, load_builtin_plugins

load_builtin_plugins()


@pytest.fixture
def client(lab_server):
    from urllib.parse import urlsplit
    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    c = HttpClient(scope, rate_per_second=100, request_budget=600)
    yield c
    c.close()


def _scan(client, url, param_name, limits=None):
    from urllib.parse import parse_qsl, urlsplit, urlunsplit
    parsed = urlsplit(url)
    params = [ParameterRef(name=k, location=ParamLocation.QUERY, original_value=v)
              for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    template = RequestTemplate(method="GET",
                               url=urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", "")),
                               parameters=params)
    param = next((p for p in params if p.name == param_name), params[0])
    baseline = collect_baseline(client, template, samples=3)
    plugin = get_plugin("sqli")
    ctx = ScanContext(task_id="t", target_scope=client.scope, request_template=template,
                      parameter=param, baseline=baseline, session=client,
                      limits=limits or {}, cancel_signal=lambda: False, probe_prefix=param_name)
    return plugin.run(ctx)


def test_numeric_value_in_quoted_context(client, lab_server):
    """id=1 但后端写成 id='{id}'：数字型 payload 不成立，必须回落到字符串型。"""
    res = _scan(client, f"{lab_server}/sqli/quoted_numeric?id=1", "id")
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, [(f.rule_id, f.status.value) for f in res.findings]
    tried = [s["style"] for s in confirmed[0].detail.get("styles_tried", [])]
    assert any("string" in s or "quoted_numeric" in s for s in tried), tried


def test_sort_parameter_reports_lead(client, lab_server):
    """排序参数拼接 ORDER BY：至少应产出“疑似排序参数注入”线索。"""
    res = _scan(client, f"{lab_server}/sqli/sort?sort=name", "sort")
    leads = [f for f in res.findings if f.status.value == "lead"]
    assert leads, [(f.rule_id, f.status.value) for f in res.findings]
    assert leads[0].detail.get("context_hint") == "sort"
    assert "排序" in leads[0].title


def test_time_based_detection_opt_in(client, lab_server):
    """时间盲注默认关闭；开启后应能在“响应内容完全相同”的场景确认。"""
    res_off = _scan(client, f"{lab_server}/sqli/time?id=1", "id")
    assert not [f for f in res_off.findings if f.status.value == "confirmed"]

    res = _scan(client, f"{lab_server}/sqli/time?id=1", "id",
                limits={"sqli_time_based": True, "sqli_time_delay": 2})
    confirmed = [f for f in res.findings if f.status.value == "confirmed"]
    assert confirmed, [(f.rule_id, f.status.value, f.detail.get("unsupported_reason"))
                       for f in res.findings]
    assert confirmed[0].rule_id == "sqli.time_based"
    samples = confirmed[0].detail.get("time_based", {}).get("samples", [])
    assert len(samples) >= 2
    assert all(s["delta_ms"] > 1000 for s in samples), samples


def test_fixed_pages_still_not_confirmed(client, lab_server):
    """修复页与无关 500 不能被新逻辑误判。"""
    for path, param in (("/sqli/numeric_fixed?id=1", "id"),
                        ("/sqli/string_fixed?q=laptop", "q")):
        res = _scan(client, f"{lab_server}{path}", param)
        assert not [f for f in res.findings if f.status.value == "confirmed"], path

    res = _scan(client, f"{lab_server}/sqli/error500?id=1", "id")
    assert not [f for f in res.findings if f.status.value == "confirmed"]