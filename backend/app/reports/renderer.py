"""HTML 报告生成（Jinja2，开启自动转义）。

要求（md 6.3 / 8.1）：
- 响应和测试内容以转义后的代码文本显示，报告中的测试内容不会执行。
- 隐藏 Cookie、Authorization 和业务敏感值。
- 每条发现记录输入位置、反射上下文、验证方式和证据编号。
"""
from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import models as orm
from ..config import BASE_DIR

TEMPLATE_DIR = BASE_DIR / "app" / "templates"

_env = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=select_autoescape(["html", "htm", "xml"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def _sev_order(sev: str) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(sev, 5)


def render_report(db, task: orm.ScanTask) -> str:
    target = db.get(orm.Target, task.target_id)
    findings = (db.query(orm.Finding)
                  .filter(orm.Finding.task_id == task.id)
                  .all())
    findings.sort(key=lambda f: (_sev_order(f.severity), f.category, f.rule_id))
    module_runs = (db.query(orm.ModuleRun).filter(orm.ModuleRun.task_id == task.id).all())

    evidence_by_id: Dict[str, orm.Evidence] = {}
    ids: List[str] = []
    for f in findings:
        for eid in (f.evidence_ids or []):
            if eid not in ids:
                ids.append(eid)
    if ids:
        rows = db.query(orm.Evidence).filter(orm.Evidence.id.in_(ids)).all()
        evidence_by_id = {r.id: r for r in rows}

    confirmed = [f for f in findings if f.status == "confirmed"]
    leads = [f for f in findings if f.status == "lead"]
    unsupported = [f for f in findings if f.status == "unsupported"]

    template = _env.get_template("report.html")
    return template.render(
        task=task,
        target=target,
        findings=findings,
        confirmed=confirmed,
        leads=leads,
        unsupported=unsupported,
        module_runs=module_runs,
        evidence_by_id=evidence_by_id,
        generated_at=datetime.utcnow(),
        limits_display=_redacted_limits(task.limits or {}),
        esc=html.escape,
    )


def _redacted_limits(limits: Dict[str, Any]) -> Dict[str, Any]:
    """报告里的限制配置需要脱敏：login 步骤里的密码不能出现。"""
    from ..scanner.auth import redact_auth_config

    safe = dict(limits)
    if safe.get("login"):
        safe["login"] = redact_auth_config(safe["login"])
    return safe


def write_report(db, task: orm.ScanTask, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    content = render_report(db, task)
    path = out_dir / f"report_{task.id}.html"
    path.write_text(content, encoding="utf-8")
    return path