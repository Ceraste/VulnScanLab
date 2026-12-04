"""多账号越权检测测试：跨账号读取、匿名访问、受保护端点不误报。"""
from __future__ import annotations

from urllib.parse import urlsplit

import pytest

from app.scanner.engine import ScannerEngine, _parse_accounts
from app.scanner.http_client import ScopeLimits


def _scope(lab_server):
    parsed = urlsplit(lab_server)
    return ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])


def _accounts():
    return [
        {"name": "admin", "username": "admin", "password": "Admin123!", "level": "high"},
        {"name": "staff", "username": "staff", "password": "Staff123!", "level": "low"},
        {"name": "anon", "anonymous": True},
    ]


def test_parse_accounts_primary_and_legacy():
    accounts = _parse_accounts({"accounts": [
        {"name": "a", "username": "u", "password": "p", "level": "medium"},
        {"name": "b", "username": "u2", "password": "p2", "level": "high"},
        {"name": "c", "username": "u3", "password": "p3", "level": "low"},
    ]})
    # 权限最高的账号成为主账号
    assert next(a for a in accounts if a["primary"])["name"] == "b"

    legacy = _parse_accounts({"login": {"username": "u", "password": "p"}})
    assert len(legacy) == 1 and legacy[0]["primary"] and legacy[0]["name"] == "primary"

    merged = _parse_accounts({
        "login": {"username": "u", "password": "p"},
        "accounts": [{"name": "staff", "username": "s", "password": "p"}],
    })
    assert merged[0]["primary"] and merged[0]["name"] == "primary"


def test_authz_detects_cross_account_and_anonymous(lab_server):
    engine = ScannerEngine(
        task_id="authz-e2e",
        base_url=lab_server + "/",
        target_name="lab",
        modules=["authz"],
        entry_urls=[
            f"{lab_server}/authz/admin",
            f"{lab_server}/authz/insecure",
            f"{lab_server}/authz/leak?user_id=1",
            f"{lab_server}/authz/idor?id=1",
        ],
        inline_templates=[],
        limits={"request_budget": 120, "rate_per_second": 50,
                "crawl_depth": 0, "crawl_max_pages": 5,
                "accounts": _accounts(),
                "authz": {"max_endpoints": 10}},
        scope=_scope(lab_server),
        session_headers={},
        browser_enabled=False,
    )
    outcome = engine.run()
    engine.close()

    assert outcome.status == "completed", outcome.errors
    by_url = {}
    for f in outcome.findings:
        by_url.setdefault(f.url, set()).add(f.rule_id)

    assert "authz.unauthenticated_access" in by_url.get(f"{lab_server}/authz/leak?user_id=1", set()), by_url
    assert "authz.cross_account_access" in by_url.get(f"{lab_server}/authz/leak?user_id=1", set()), by_url
    assert "authz.cross_account_access" in by_url.get(f"{lab_server}/authz/idor?id=1", set()), by_url
    # 受保护端点：staff/匿名都被 403/302 拦截，不应报告
    assert f"{lab_server}/authz/admin" not in by_url, by_url
    # 公共页面（无管理路径、无对象 ID）不应被当成越权
    assert f"{lab_server}/authz/insecure" not in by_url, by_url


def test_authz_requires_second_account(lab_server):
    engine = ScannerEngine(
        task_id="authz-single", base_url=lab_server + "/", target_name="lab",
        modules=["authz"], entry_urls=[f"{lab_server}/authz/insecure"], inline_templates=[],
        limits={"request_budget": 50, "rate_per_second": 50, "crawl_depth": 0,
                "crawl_max_pages": 2,
                "accounts": [{"name": "admin", "username": "admin",
                              "password": "Admin123!", "primary": True}]},
        scope=_scope(lab_server), session_headers={}, browser_enabled=False,
    )
    outcome = engine.run()
    engine.close()
    assert not outcome.findings
    run = outcome.module_results["authz"]
    assert run.status.value == "unsupported"
    assert "更低" in run.unsupported_reason

def test_authz_requires_lower_privilege_account(lab_server):
    """同级账号无法证明越权，应返回 unsupported。"""
    engine = ScannerEngine(
        task_id="authz-same-level", base_url=lab_server + "/", target_name="lab",
        modules=["authz"], entry_urls=[f"{lab_server}/authz/idor?id=1"], inline_templates=[],
        limits={"request_budget": 50, "rate_per_second": 50, "crawl_depth": 0,
                "crawl_max_pages": 2,
                "accounts": [
                    {"name": "admin", "username": "admin", "password": "Admin123!", "level": "high"},
                    {"name": "other", "username": "staff", "password": "Staff123!", "level": "high"},
                ]},
        scope=_scope(lab_server), session_headers={}, browser_enabled=False,
    )
    outcome = engine.run()
    engine.close()
    assert not outcome.findings
    run = outcome.module_results["authz"]
    assert run.status.value == "unsupported"
    assert "更低" in run.unsupported_reason
