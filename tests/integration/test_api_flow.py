"""API 与 Worker 端到端测试：创建目标 → 创建任务 → Worker 执行 → 查询发现 → 报告。

重点验证（md 8.1 / 9.2）：
- 任务失败不会被显示成“无漏洞”
- 未实现模块明确标记 unsupported，不产生伪造发现
- 报告内容转义，不执行目标返回内容
"""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def api_client():
    from app.db import init_db
    from app.main import app

    init_db()
    with TestClient(app) as client:
        yield client


@pytest.fixture(scope="module")
def worker():
    from app.worker import Worker

    return Worker()


def _create_target(client, base_url):
    resp = client.post("/api/targets", json={
        "name": "lab",
        "base_url": base_url,
        "allowed_hosts": [],
        "allowed_path_prefixes": ["/"],
    })
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_full_scan_flow(api_client, worker, lab_server):
    target = _create_target(api_client, lab_server + "/")
    resp = api_client.post("/api/tasks", json={
        "target_id": target["id"],
        "modules": ["sqli", "xss"],
        "entry_urls": [
            f"{lab_server}/sqli/numeric?id=1",
            f"{lab_server}/sqli/string?q=laptop",
            f"{lab_server}/xss/reflect?q=hello",
        ],
        "limits": {"request_budget": 400, "rate_per_second": 50},
    })
    assert resp.status_code == 201, resp.text
    task_id = resp.json()["id"]

    assert worker.run_once() is True

    detail = api_client.get(f"/api/tasks/{task_id}").json()
    assert detail["status"] == "completed", detail
    assert detail["input_point_total"] >= 3
    runs = {r["module"]: r for r in detail["module_runs"]}
    assert "sqli" in runs and "xss" in runs

    findings = api_client.get(f"/api/tasks/{task_id}/findings").json()
    confirmed = [f for f in findings if f["status"] == "confirmed"]
    categories = {f["category"] for f in confirmed}
    assert "sqli" in categories, findings

    # 每条发现都能打开详情，且证据带探测编号
    for f in findings:
        fd = api_client.get(f"/api/findings/{f['id']}").json()
        assert fd["remediation"]
        assert fd["fingerprint"]
        for ev in fd["evidence"]:
            assert ev["probe_id"]

    report = api_client.get(f"/api/tasks/{task_id}/report")
    assert report.status_code == 200
    html_text = report.text
    assert "Web 漏洞扫描报告" in html_text
    # 报告不应包含未转义的 script 标签（目标页面里的 payload 必须被转义）
    assert "<script>__vulnscan_report" not in html_text


def test_unimplemented_module_marked_unsupported(api_client, worker, lab_server):
    target = _create_target(api_client, lab_server + "/")
    resp = api_client.post("/api/tasks", json={
        "target_id": target["id"],
        "modules": ["ssrf"],
        "entry_urls": [f"{lab_server}/plain"],
        "limits": {"request_budget": 50, "rate_per_second": 50},
    })
    task_id = resp.json()["id"]
    worker.run_once()
    detail = api_client.get(f"/api/tasks/{task_id}").json()
    runs = {r["module"]: r for r in detail["module_runs"]}
    assert runs["ssrf"]["status"] == "unsupported"
    assert runs["ssrf"]["unsupported_reason"]
    findings = api_client.get(f"/api/tasks/{task_id}/findings").json()
    assert findings == []


def test_scope_rejection(api_client, lab_server):
    from urllib.parse import urlsplit
    target_host = urlsplit(lab_server).hostname
    resp = api_client.post("/api/targets", json={
        "name": "bad",
        "base_url": lab_server + "/",
        # 允许主机与 base_url 不同 -> 必须被拒
        "allowed_hosts": [{"host": "example.com", "port": 80}],
        "allowed_path_prefixes": ["/"],
    })
    assert resp.status_code == 400
    assert target_host


def test_cancel_queued_task(api_client):
    target = _create_target(api_client, "http://127.0.0.1:9/")
    resp = api_client.post("/api/tasks", json={"target_id": target["id"], "modules": ["sqli"]})
    task_id = resp.json()["id"]
    cancel = api_client.post(f"/api/tasks/{task_id}/cancel")
    assert cancel.status_code == 200
    assert cancel.json()["status"] == "cancelled"


def test_target_session_header_not_leaked(api_client, lab_server):
    resp = api_client.post("/api/targets", json={
        "name": "session-test",
        "base_url": lab_server + "/",
        "session_headers": {"Cookie": "session=secretvalue"},
    })
    assert resp.status_code == 201
    body = resp.json()
    assert "secretvalue" not in str(body)
    assert body["session_header_names"] == ["Cookie"]


def test_task_with_auto_login_reports_auth_ok(api_client, worker, lab_server):
    """自动登录配置经 API -> Worker -> 引擎 全链路生效。"""
    resp = api_client.post("/api/tasks", json={
        "target_id": _create_target(api_client, lab_server + "/")["id"],
        "modules": ["sqli"],
        "entry_urls": [f"{lab_server}/secure/report?id=laptop"],
        "request_templates": [{
            "method": "GET",
            "url": f"{lab_server}/secure/report",
            "parameters": [{"name": "id", "location": "query", "original_value": "laptop"}],
        }],
        "limits": {
            "request_budget": 200,
            "rate_per_second": 50,
            "crawl_depth": 0,
            "login": {
                "steps": [
                    {"type": "form", "path": "/gate",
                     "fields": {"invite_code": "lab-invite", "next": "/"}},
                    {"type": "form", "path": "/login",
                     "fields": {"username": "admin", "password": "Admin123!"}},
                ],
                "login_paths": ["/login", "/gate"],
                "failure_markers": ["用户名或密码错误"],
            },
        },
    })
    assert resp.status_code == 201, resp.text
    task_id = resp.json()["id"]
    assert worker.run_once() is True

    detail = api_client.get(f"/api/tasks/{task_id}").json()
    assert detail["auth_status"] == "ok", detail.get("auth_detail")
    # 需要登录的注入点必须被真正测试到（而不是被当成“无漏洞”）
    findings = api_client.get(f"/api/tasks/{task_id}/findings").json()
    assert any(f["rule_id"] == "sqli.boolean_diff" for f in findings), findings


def test_task_with_bad_login_marks_auth_failed(api_client, worker, lab_server):
    resp = api_client.post("/api/tasks", json={
        "target_id": _create_target(api_client, lab_server + "/")["id"],
        "modules": ["sqli"],
        "entry_urls": [f"{lab_server}/employees"],
        "limits": {
            "request_budget": 50,
            "login": {
                "steps": [{"type": "form", "path": "/login",
                           "fields": {"username": "admin", "password": "wrong"}}],
                "login_paths": ["/login"],
                "failure_markers": ["用户名或密码错误"],
            },
        },
    })
    task_id = resp.json()["id"]
    worker.run_once()
    detail = api_client.get(f"/api/tasks/{task_id}").json()
    assert detail["status"] == "failed"
    assert detail["auth_status"] == "failed"
    assert "登录" in detail["error"] or "auth" in detail["error"].lower()


def test_report_hides_login_password(api_client, worker, lab_server):
    resp = api_client.post("/api/tasks", json={
        "target_id": _create_target(api_client, lab_server + "/")["id"],
        "modules": ["sqli"],
        "entry_urls": [f"{lab_server}/sqli/numeric?id=1"],
        "limits": {
            "request_budget": 100,
            "rate_per_second": 50,
            "login": {
                "steps": [
                    {"type": "form", "path": "/gate",
                     "fields": {"invite_code": "lab-invite", "next": "/"}},
                    {"type": "form", "path": "/login",
                     "fields": {"username": "admin", "password": "Admin123!"}},
                ],
                "login_paths": ["/login", "/gate"],
            },
        },
    })
    task_id = resp.json()["id"]
    worker.run_once()
    html_text = api_client.get(f"/api/tasks/{task_id}/report").text
    assert "Admin123!" not in html_text
    assert "lab-invite" not in html_text