"""持久化引擎结果到数据库：module_runs / findings / evidence / 任务状态。"""
from __future__ import annotations

from datetime import datetime
from typing import Dict

from sqlalchemy.orm import Session

from . import models as orm
from .scanner.engine import EngineOutcome
from .scanner.models import ModuleStatus, PluginResult


MODULE_STATUS_MAP = {
    ModuleStatus.PENDING: "pending",
    ModuleStatus.RUNNING: "running",
    ModuleStatus.COMPLETED: "completed",
    ModuleStatus.PARTIAL: "partial",
    ModuleStatus.FAILED: "failed",
    ModuleStatus.CANCELLED: "cancelled",
    ModuleStatus.UNSUPPORTED: "unsupported",
}


def persist_outcome(db: Session, task: orm.ScanTask, outcome: EngineOutcome) -> None:
    now = datetime.utcnow()

    # 1) 证据先落库（finding 关联需要 id；按 probe_id 去重）
    evidence_by_probe: Dict[str, orm.Evidence] = {}
    for rec in outcome.evidence:
        if rec.probe_id in evidence_by_probe:
            continue
        row = orm.Evidence(
            task_id=task.id,
            probe_id=rec.probe_id,
            kind=rec.kind,
            label=rec.label,
            request_summary=rec.request_summary,
            response_snippet=rec.response_snippet[:20000],
            diff_summary=rec.diff_summary,
            extra=rec.extra,
            created_at=now,
        )
        db.add(row)
        evidence_by_probe[rec.probe_id] = row
    db.flush()

    # 2) 发现
    for finding in outcome.findings:
        ev_rows = []
        for ev in finding.evidence:
            row = evidence_by_probe.get(ev.probe_id)
            if row is not None:
                ev_rows.append(row)
        row = orm.Finding(
            task_id=task.id,
            rule_id=finding.rule_id,
            category=finding.category,
            title=finding.title,
            url=finding.url,
            method=finding.method.upper(),
            parameter_location=finding.parameter_location.value,
            parameter_name=finding.parameter_name,
            severity=finding.severity.value,
            confidence=finding.confidence.value,
            status=finding.status.value,
            review_status="open",
            fingerprint=finding.fingerprint(),
            evidence_ids=[e.id for e in ev_rows],
            remediation=finding.remediation,
            detail=finding.detail,
            created_at=now,
        )
        db.add(row)
        db.flush()
        for ev in ev_rows:
            ev.finding_id = row.id

    # 3) 模块运行记录
    for module, res in outcome.module_results.items():
        db.add(
            orm.ModuleRun(
                task_id=task.id,
                module=module,
                status=MODULE_STATUS_MAP.get(res.status, "completed"),
                points_total=res.points_total,
                points_done=res.points_done,
                points_unsupported=res.points_unsupported,
                requests_made=res.requests_made,
                findings_count=len(res.findings),
                unsupported_reason=(res.unsupported_reason or "")[:5000],
                error=(res.error or "")[:5000],
                started_at=outcome.started_at,
                finished_at=outcome.finished_at,
            )
        )

    # 4) 任务
    task.status = outcome.status
    task.phase = outcome.phase
    task.request_count = outcome.request_count
    task.input_point_total = outcome.input_point_total
    task.input_point_done = outcome.input_point_done
    task.finding_count = len(outcome.findings)
    task.auth_status = outcome.auth_status
    task.auth_detail = (outcome.auth_detail or "")[:5000]
    task.retry_count = outcome.retry_count
    task.throttled_count = outcome.throttled_count
    task.session_refreshes = outcome.session_refreshes
    task.notes = "; ".join(outcome.unsupported)[:5000]
    task.started_at = task.started_at or outcome.started_at
    task.finished_at = outcome.finished_at or now
    task.heartbeat_at = now
    if outcome.errors:
        task.error = "; ".join(outcome.errors)[:5000]
    db.flush()