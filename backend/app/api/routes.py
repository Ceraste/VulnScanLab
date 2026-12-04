"""API 路由：目标、任务、发现、报告、插件信息。"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session

from .. import models as orm
from ..config import DEFAULT_LIMITS, REPORT_DIR
from ..db import get_db
from ..reports.renderer import render_report
from ..scanner.http_client import ScopeLimits
from ..scanner.plugins import load_builtin_plugins, available_plugins, plugin_class
from ..schemas import (
    AuthTestIn,
    AuthTestOut,
    CompareFindingOut,
    CompareOut,
    FindingDetail,
    FindingOut,
    ModuleRunOut,
    PluginInfo,
    ReviewUpdate,
    TargetCreate,
    TargetOut,
    TaskCreate,
    TaskDetail,
    TaskOut,
)

router = APIRouter()

load_builtin_plugins()


# ------------------------------------------------------------------ helper
def _target_out(t: orm.Target) -> TargetOut:
    return TargetOut(
        id=t.id,
        name=t.name,
        base_url=t.base_url,
        allowed_hosts=t.allowed_hosts or [],
        allowed_path_prefixes=t.allowed_path_prefixes or [],
        max_requests_per_second=t.max_requests_per_second,
        verify_tls=t.verify_tls,
        description=t.description,
        created_at=t.created_at,
        session_header_names=sorted((t.session_headers or {}).keys()),
    )


def _task_out(t: orm.ScanTask, target_name: str = "") -> TaskOut:
    return TaskOut(
        id=t.id,
        target_id=t.target_id,
        target_name=target_name,
        modules=t.modules or [],
        status=t.status,
        phase=t.phase,
        error=t.error or "",
        request_count=t.request_count or 0,
        input_point_total=t.input_point_total or 0,
        input_point_done=t.input_point_done or 0,
        finding_count=t.finding_count or 0,
        auth_status=getattr(t, "auth_status", "none") or "none",
        auth_detail=getattr(t, "auth_detail", "") or "",
        retry_count=getattr(t, "retry_count", 0) or 0,
        throttled_count=getattr(t, "throttled_count", 0) or 0,
        session_refreshes=getattr(t, "session_refreshes", 0) or 0,
        notes=getattr(t, "notes", "") or "",
        heartbeat_at=t.heartbeat_at,
        started_at=t.started_at,
        finished_at=t.finished_at,
        created_at=t.created_at,
    )


# ------------------------------------------------------------------ targets
@router.post("/targets", response_model=TargetOut, status_code=201)
def create_target(payload: TargetCreate, db: Session = Depends(get_db)) -> TargetOut:
    from urllib.parse import urlsplit

    base = urlsplit(payload.base_url)
    hosts = [h.model_dump() for h in payload.allowed_hosts]
    if not hosts:
        hosts = [{"host": base.hostname, "port": base.port or (443 if base.scheme == "https" else 80)}]

    # 范围校验：base_url 必须在允许主机内
    target = orm.Target(
        name=payload.name or base.hostname or payload.base_url,
        base_url=payload.base_url,
        allowed_hosts=hosts,
        allowed_path_prefixes=payload.allowed_path_prefixes or ["/"],
        max_requests_per_second=payload.max_requests_per_second,
        session_headers=payload.session_headers,
        verify_tls=payload.verify_tls,
        description=payload.description,
    )
    scope = ScopeLimits.from_target(target)
    if not scope.allows(payload.base_url):
        raise HTTPException(400, "base_url 不在 allowed_hosts / allowed_path_prefixes 范围内")

    db.add(target)
    db.commit()
    db.refresh(target)
    return _target_out(target)


@router.get("/targets", response_model=List[TargetOut])
def list_targets(db: Session = Depends(get_db)) -> List[TargetOut]:
    rows = db.query(orm.Target).order_by(orm.Target.created_at.desc()).all()
    return [_target_out(t) for t in rows]


@router.get("/targets/{target_id}", response_model=TargetOut)
def get_target(target_id: str, db: Session = Depends(get_db)) -> TargetOut:
    t = db.get(orm.Target, target_id)
    if t is None:
        raise HTTPException(404, "target not found")
    return _target_out(t)


@router.delete("/targets/{target_id}", status_code=204)
def delete_target(target_id: str, db: Session = Depends(get_db)):
    t = db.get(orm.Target, target_id)
    if t is None:
        raise HTTPException(404, "target not found")
    db.delete(t)
    db.commit()


# ------------------------------------------------------------------ tasks
@router.post("/tasks", response_model=TaskOut, status_code=201)
def create_task(payload: TaskCreate, db: Session = Depends(get_db)) -> TaskOut:
    target = db.get(orm.Target, payload.target_id)
    if target is None:
        raise HTTPException(404, "target not found")

    limits = payload.limits.model_dump(exclude_none=True)
    scope = ScopeLimits.from_target(target)
    if payload.entry_urls:
        out_of_scope = [u for u in payload.entry_urls if not scope.allows(u)]
        if out_of_scope:
            raise HTTPException(400, f"entry_urls 超出范围: {out_of_scope[:3]}")

    templates_inline = [t.model_dump() for t in payload.request_templates]

    task = orm.ScanTask(
        target_id=target.id,
        modules=payload.modules,
        entry_urls=payload.entry_urls or [target.base_url],
        request_templates_inline=templates_inline,
        limits=limits,
        status="queued",
        phase="queued",
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    return _task_out(task, target.name)


@router.get("/tasks", response_model=List[TaskOut])
def list_tasks(limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db)) -> List[TaskOut]:
    rows = (db.query(orm.ScanTask)
              .order_by(orm.ScanTask.created_at.desc())
              .limit(limit).all())
    names = {t.id: t.name for t in db.query(orm.Target).all()}
    return [_task_out(t, names.get(t.target_id, "")) for t in rows]


@router.get("/tasks/{task_id}", response_model=TaskDetail)
def get_task(task_id: str, db: Session = Depends(get_db)) -> TaskDetail:
    t = db.get(orm.ScanTask, task_id)
    if t is None:
        raise HTTPException(404, "task not found")
    target = db.get(orm.Target, t.target_id)
    base = _task_out(t, target.name if target else "")
    runs = db.query(orm.ModuleRun).filter(orm.ModuleRun.task_id == task_id).all()
    return TaskDetail(**base.model_dump(), module_runs=[ModuleRunOut.model_validate(r) for r in runs])


@router.post("/tasks/{task_id}/cancel", response_model=TaskOut)
def cancel_task(task_id: str, db: Session = Depends(get_db)) -> TaskOut:
    t = db.get(orm.ScanTask, task_id)
    if t is None:
        raise HTTPException(404, "task not found")
    if t.status in ("queued",):
        t.status = "cancelled"
        t.phase = "report"
        from datetime import datetime
        t.finished_at = datetime.utcnow()
    elif t.status in ("running",):
        t.status = "cancel_requested"
    # 已终结状态保持不变
    db.commit()
    db.refresh(t)
    return _task_out(t)


@router.delete("/tasks/{task_id}", status_code=204)
def delete_task(task_id: str, db: Session = Depends(get_db)):
    t = db.get(orm.ScanTask, task_id)
    if t is None:
        raise HTTPException(404, "task not found")
    if t.status in ("running", "cancel_requested"):
        raise HTTPException(409, "任务仍在执行，请先取消并等待 Worker 收尾")
    db.delete(t)
    db.commit()


# ------------------------------------------------------------------ findings
@router.get("/tasks/{task_id}/findings", response_model=List[FindingOut])
def list_findings(task_id: str, category: Optional[str] = None,
                  status: Optional[str] = None,
                  db: Session = Depends(get_db)) -> List[FindingOut]:
    if db.get(orm.ScanTask, task_id) is None:
        raise HTTPException(404, "task not found")
    q = db.query(orm.Finding).filter(orm.Finding.task_id == task_id)
    if category:
        q = q.filter(orm.Finding.category == category)
    if status:
        q = q.filter(orm.Finding.status == status)
    rows = q.order_by(orm.Finding.created_at.asc()).all()
    return [FindingOut.model_validate(r) for r in rows]


@router.get("/findings/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: str, db: Session = Depends(get_db)) -> FindingDetail:
    f = db.get(orm.Finding, finding_id)
    if f is None:
        raise HTTPException(404, "finding not found")
    base = FindingOut.model_validate(f)
    ids = f.evidence_ids or []
    from ..schemas import EvidenceOut
    evs = []
    if ids:
        rows = db.query(orm.Evidence).filter(orm.Evidence.id.in_(ids)).all()
        order = {eid: idx for idx, eid in enumerate(ids)}
        rows.sort(key=lambda r: order.get(r.id, 999))
        evs = [EvidenceOut.model_validate(r) for r in rows]
    return FindingDetail(**base.model_dump(), evidence=evs)


@router.patch("/findings/{finding_id}/review", response_model=FindingOut)
def review_finding(finding_id: str, payload: ReviewUpdate, db: Session = Depends(get_db)) -> FindingOut:
    f = db.get(orm.Finding, finding_id)
    if f is None:
        raise HTTPException(404, "finding not found")
    f.review_status = payload.review_status
    if payload.review_note is not None:
        f.review_note = payload.review_note[:2000]
    db.commit()
    db.refresh(f)
    return FindingOut.model_validate(f)


@router.post("/findings/batch-review")
def batch_review(payload: Dict[str, Any], db: Session = Depends(get_db)) -> Dict[str, Any]:
    """批量复核：{"ids": [...], "review_status": "accepted", "review_note": "..."}"""
    ids = [str(i) for i in (payload.get("ids") or [])]
    status = str(payload.get("review_status") or "")
    if not ids or status not in ("open", "accepted", "rejected"):
        raise HTTPException(400, "需要 ids 与合法的 review_status")
    updated = 0
    for fid in ids:
        f = db.get(orm.Finding, fid)
        if f is None:
            continue
        f.review_status = status
        if payload.get("review_note") is not None:
            f.review_note = str(payload["review_note"])[:2000]
        updated += 1
    db.commit()
    return {"updated": updated}


@router.get("/tasks/{task_id}/compare", response_model=CompareOut)
def compare_tasks(task_id: str, with_task_id: str = Query(..., alias="with"),
                  db: Session = Depends(get_db)) -> CompareOut:
    """复扫对比：按 fingerprint 给出 新增 / 已修复 / 仍存在 三态。"""
    base_task = db.get(orm.ScanTask, task_id)
    other_task = db.get(orm.ScanTask, with_task_id)
    if base_task is None or other_task is None:
        raise HTTPException(404, "task not found")

    base_rows = db.query(orm.Finding).filter(orm.Finding.task_id == task_id).all()
    other_rows = db.query(orm.Finding).filter(orm.Finding.task_id == with_task_id).all()
    base_keys = {r.fingerprint for r in base_rows}
    other_keys = {r.fingerprint for r in other_rows}

    def to_out(r) -> CompareFindingOut:
        return CompareFindingOut(
            id=r.id, category=r.category, title=r.title, url=r.url,
            parameter_location=r.parameter_location, parameter_name=r.parameter_name,
            severity=r.severity, confidence=r.confidence, status=r.status,
            fingerprint=r.fingerprint,
        )

    return CompareOut(
        base_task=task_id,
        other_task=with_task_id,
        total_base=len(base_rows),
        total_other=len(other_rows),
        new=[to_out(r) for r in base_rows if r.fingerprint not in other_keys],
        fixed=[to_out(r) for r in other_rows if r.fingerprint not in base_keys],
        still_present=[to_out(r) for r in base_rows if r.fingerprint in other_keys],
    )


@router.post("/targets/{target_id}/auth-test", response_model=AuthTestOut)
def auth_test(target_id: str, payload: AuthTestIn, db: Session = Depends(get_db)) -> AuthTestOut:
    """只验证登录配置能否建立会话，不执行扫描。用于前端“测试登录”按钮。"""
    from ..scanner.auth import AuthConfig, AuthError, AuthSession
    from ..scanner.http_client import ScopeLimits

    target = db.get(orm.Target, target_id)
    if target is None:
        raise HTTPException(404, "target not found")

    raw = payload.model_dump()
    raw["auto_discover"] = True
    config = AuthConfig.from_dict(raw)
    if not config.enabled:
        raise HTTPException(400, "请提供用户名/密码或显式登录步骤")

    scope = ScopeLimits.from_target(target)
    session = AuthSession(config, target.base_url, verify_tls=target.verify_tls)
    try:
        headers = session.establish()
    except AuthError as exc:
        return AuthTestOut(ok=False, detail=str(exc)[:500], discovery=session.discovery)
    finally:
        session.close()

    cookie_names = sorted(
        part.split("=", 1)[0].strip()
        for part in (headers.get("Cookie", "") or "").split(";")
        if "=" in part
    )
    header_names = sorted(k for k in headers.keys() if k.lower() != "cookie")
    return AuthTestOut(
        ok=True,
        detail=f"建立会话成功（{len(cookie_names)} 个 Cookie）",
        cookie_names=cookie_names,
        header_names=header_names,
        discovery=session.discovery,
    )


# ------------------------------------------------------------------ report
@router.get("/tasks/{task_id}/report", response_class=HTMLResponse)
def get_report(task_id: str, db: Session = Depends(get_db)) -> HTMLResponse:
    t = db.get(orm.ScanTask, task_id)
    if t is None:
        raise HTTPException(404, "task not found")
    return HTMLResponse(render_report(db, t))


@router.get("/tasks/{task_id}/report/file", response_class=JSONResponse)
def get_report_file(task_id: str, db: Session = Depends(get_db)) -> JSONResponse:
    """生成报告文件并返回路径（用于导出/归档）。"""
    from ..reports.renderer import write_report

    t = db.get(orm.ScanTask, task_id)
    if t is None:
        raise HTTPException(404, "task not found")
    path = write_report(db, t, REPORT_DIR)
    return JSONResponse({"path": str(path), "download_url": f"/api/tasks/{task_id}/report"})


# ------------------------------------------------------------------ misc
@router.post("/import/openapi")
def import_openapi(payload: Dict[str, Any], base_url: str = Query("")) -> Dict[str, Any]:
    """把 OpenAPI 文档转成请求模板（用于创建任务时的 request_templates）。"""
    from ..scanner.importers import from_openapi

    templates = from_openapi(payload, base_url)
    return {"count": len(templates), "templates": templates}


@router.post("/import/har")
def import_har(payload: Dict[str, Any], base_url: str = Query("")) -> Dict[str, Any]:
    """把浏览器导出的 HAR 转成请求模板。"""
    from ..scanner.importers import from_har

    templates = from_har(payload, base_url)
    return {"count": len(templates), "templates": templates}


@router.get("/plugins", response_model=List[PluginInfo])
def list_plugins() -> List[PluginInfo]:
    out: List[PluginInfo] = []
    for name in available_plugins():
        cls = plugin_class(name)
        implemented = getattr(cls, "version", "0.0") != "0.0"
        out.append(
            PluginInfo(
                name=name,
                title=getattr(cls, "title", "") or name,
                version=getattr(cls, "version", "0.0"),
                supported_locations=[loc.value for loc in getattr(cls, "supported_locations", ())],
                implemented=implemented,
            )
        )
    return out


@router.get("/config/defaults")
def get_defaults() -> Dict[str, Any]:
    return DEFAULT_LIMITS