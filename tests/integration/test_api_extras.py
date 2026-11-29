"""新增 API 测试：登录测试、复扫对比、复核备注与批量复核。"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def api_client():
    from app.db import init_db
    from app.main import app

    init_db()
    with TestClient(app) as client:
        yield client


@pytest.fixture
def sample_task(lab_server):
    """直接落库两个任务及其发现，避免测试依赖完整扫描耗时。"""
    from app import models as orm
    from app.db import SessionLocal

    with SessionLocal() as db:
        target = orm.Target(
            name="api-extras", base_url=lab_server + "/",
            allowed_hosts=[{"host": "127.0.0.1", "port": None}],
            allowed_path_prefixes=["/"], session_headers={},
        )
        db.add(target)
        db.flush()
        base_task = orm.ScanTask(target_id=target.id, modules=["sqli"], status="completed",
                                 phase="report", entry_urls=[], request_templates_inline=[],
                                 limits={})
        other_task = orm.ScanTask(target_id=target.id, modules=["sqli"], status="completed",
                                  phase="report", entry_urls=[], request_templates_inline=[],
                                  limits={})
        db.add_all([base_task, other_task])
        db.flush()

        keep = "sqli.boolean_diff|/a|GET|query|id|boolean"
        gone = "sqli.boolean_diff|/b|GET|query|q|boolean"
        new_one = "xss.reflected_executed|/c|GET|query|q|html_text"

        def mk(task_id, fp, url, param):
            return orm.Finding(
                task_id=task_id, rule_id=fp.split("|")[0],
                category="sqli" if fp.startswith("sqli") else "xss",
                title="t", url=url, method="GET", parameter_location="query",
                parameter_name=param, severity="high", confidence="high",
                status="confirmed", review_status="open", fingerprint=fp,
                evidence_ids=[], remediation="r", detail={},
            )

        db.add_all([
            mk(base_task.id, keep, "/a", "id"),
            mk(other_task.id, keep, "/a", "id"),
            mk(other_task.id, gone, "/b", "q"),
            mk(base_task.id, new_one, "/c", "q"),
        ])
        db.commit()
        ids = {"target": target.id, "base": base_task.id, "other": other_task.id}
    return ids


def test_auth_test_endpoint(api_client, lab_server, sample_task):
    resp = api_client.post(f"/api/targets/{sample_task['target']}/auth-test", json={
        "username": "admin", "password": "Admin123!",
        "extra_fields": {"invite_code": "lab-invite"},
    })
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["ok"] is True, body
    assert "LABSID" in body["cookie_names"], body
    assert body["discovery"]


def test_auth_test_reports_failure(api_client, sample_task):
    resp = api_client.post(f"/api/targets/{sample_task['target']}/auth-test", json={
        "username": "admin", "password": "wrong-password",
        "extra_fields": {"invite_code": "lab-invite"},
    })
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is False
    assert body["detail"]


def test_compare_tasks(api_client, sample_task):
    resp = api_client.get(f"/api/tasks/{sample_task['base']}/compare",
                          params={"with": sample_task["other"]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_base"] == 2 and body["total_other"] == 2
    assert [f["fingerprint"] for f in body["new"]] == ["xss.reflected_executed|/c|GET|query|q|html_text"]
    assert [f["fingerprint"] for f in body["fixed"]] == ["sqli.boolean_diff|/b|GET|query|q|boolean"]
    assert [f["fingerprint"] for f in body["still_present"]] == ["sqli.boolean_diff|/a|GET|query|id|boolean"]


def test_review_note_and_detail(api_client, sample_task):
    findings = api_client.get(f"/api/tasks/{sample_task['base']}/findings").json()
    fid = findings[0]["id"]
    resp = api_client.patch(f"/api/findings/{fid}/review",
                            json={"review_status": "accepted", "review_note": "已人工确认"})
    assert resp.status_code == 200
    assert resp.json()["review_note"] == "已人工确认"

    detail = api_client.get(f"/api/findings/{fid}").json()
    assert detail["review_status"] == "accepted"
    assert detail["review_note"] == "已人工确认"


def test_batch_review(api_client, sample_task):
    findings = api_client.get(f"/api/tasks/{sample_task['base']}/findings").json()
    ids = [f["id"] for f in findings]
    resp = api_client.post("/api/findings/batch-review",
                           json={"ids": ids, "review_status": "rejected", "review_note": "误报"})
    assert resp.status_code == 200
    assert resp.json()["updated"] == len(ids)
    for f in api_client.get(f"/api/tasks/{sample_task['base']}/findings").json():
        assert f["review_status"] == "rejected"