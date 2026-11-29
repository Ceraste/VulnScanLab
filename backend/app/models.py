"""数据库模型：targets / scan_tasks / request_templates / module_runs / findings / evidence。

注意：认证信息只用于任务执行，界面、日志和导出报告使用脱敏值。
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from .db import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> datetime:
    return datetime.utcnow()


class Target(Base):
    __tablename__ = "targets"

    id = Column(String(32), primary_key=True, default=_uuid)
    name = Column(String(200), nullable=False, default="")
    base_url = Column(String(2000), nullable=False)

    # 允许范围：主机白名单（含端口）、路径前缀白名单
    allowed_hosts = Column(JSON, nullable=False, default=list)   # [{"host": "127.0.0.1", "port": 5000}]
    allowed_path_prefixes = Column(JSON, nullable=False, default=list)  # ["/"]
    max_requests_per_second = Column(Float, nullable=True)

    # 任务级会话配置（Cookie / 请求头），仅用于任务执行
    session_headers = Column(JSON, nullable=False, default=dict)  # {"Cookie": "...", "Authorization": "..."}
    verify_tls = Column(Boolean, nullable=False, default=True)

    description = Column(Text, nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=_now)

    tasks = relationship("ScanTask", back_populates="target", cascade="all, delete-orphan")


class ScanTask(Base):
    __tablename__ = "scan_tasks"

    id = Column(String(32), primary_key=True, default=_uuid)
    target_id = Column(String(32), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)

    modules = Column(JSON, nullable=False, default=list)          # ["sqli", "xss"]
    entry_urls = Column(JSON, nullable=False, default=list)       # 起始采集 URL，默认用 target.base_url
    request_templates_inline = Column(JSON, nullable=False, default=list)  # 用户提供的请求模板
    limits = Column(JSON, nullable=False, default=dict)           # 覆盖 DEFAULT_LIMITS

    # 状态：queued / running / cancel_requested / cancelled / completed / failed / interrupted
    status = Column(String(32), nullable=False, default="queued", index=True)
    phase = Column(String(32), nullable=False, default="queued")  # crawl / detect / verify / report
    error = Column(Text, nullable=False, default="")

    request_count = Column(Integer, nullable=False, default=0)
    input_point_total = Column(Integer, nullable=False, default=0)
    input_point_done = Column(Integer, nullable=False, default=0)
    finding_count = Column(Integer, nullable=False, default=0)

    # 认证与会话状态：none / ok / failed / expired
    auth_status = Column(String(16), nullable=False, default="none")
    auth_detail = Column(Text, nullable=False, default="")
    retry_count = Column(Integer, nullable=False, default=0)
    throttled_count = Column(Integer, nullable=False, default=0)
    session_refreshes = Column(Integer, nullable=False, default=0)

    # 覆盖范围说明：被跳过的写操作请求、不支持的参数位置等（不属错误）
    notes = Column(Text, nullable=False, default="")

    heartbeat_at = Column(DateTime, nullable=True)
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=_now, index=True)

    target = relationship("Target", back_populates="tasks")
    module_runs = relationship("ModuleRun", back_populates="task", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="task", cascade="all, delete-orphan")
    evidence = relationship("Evidence", back_populates="task", cascade="all, delete-orphan")


class RequestTemplate(Base):
    """可复用的请求模板（后续导入/导出用；第一周任务内投递的模板存放在 scan_tasks.request_templates_inline）。"""

    __tablename__ = "request_templates"

    id = Column(String(32), primary_key=True, default=_uuid)
    target_id = Column(String(32), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(200), nullable=False, default="")
    method = Column(String(10), nullable=False, default="GET")
    url = Column(String(4000), nullable=False)
    headers = Column(JSON, nullable=False, default=dict)
    body = Column(Text, nullable=False, default="")
    content_type = Column(String(200), nullable=False, default="")
    parameters = Column(JSON, nullable=False, default=list)       # [{"name","location","original_value"}]
    # 业务动作配置（上传/CSRF 用）：{"type": "..."}
    action_config = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, nullable=False, default=_now)


class ModuleRun(Base):
    __tablename__ = "module_runs"

    id = Column(String(32), primary_key=True, default=_uuid)
    task_id = Column(String(32), ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    module = Column(String(32), nullable=False)

    # pending / running / completed / partial / failed / cancelled / unsupported
    status = Column(String(32), nullable=False, default="pending")
    points_total = Column(Integer, nullable=False, default=0)
    points_done = Column(Integer, nullable=False, default=0)
    points_unsupported = Column(Integer, nullable=False, default=0)
    requests_made = Column(Integer, nullable=False, default=0)
    findings_count = Column(Integer, nullable=False, default=0)

    unsupported_reason = Column(Text, nullable=False, default="")
    error = Column(Text, nullable=False, default="")
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)

    task = relationship("ScanTask", back_populates="module_runs")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(String(32), primary_key=True, default=_uuid)
    task_id = Column(String(32), ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_id = Column(String(80), nullable=False)          # 如 sqli.boolean_error / xss.reflected.html_text
    category = Column(String(32), nullable=False)         # sqli / xss / upload / csrf / ssrf
    title = Column(String(300), nullable=False, default="")

    url = Column(String(4000), nullable=False)
    method = Column(String(10), nullable=False, default="GET")
    parameter_location = Column(String(32), nullable=False)  # query / form / json / upload / header
    parameter_name = Column(String(200), nullable=False, default="")

    severity = Column(String(16), nullable=False, default="medium")     # 可能影响
    confidence = Column(String(16), nullable=False, default="low")      # 证据充分程度
    status = Column(String(32), nullable=False, default="confirmed")    # confirmed / lead / unsupported
    review_status = Column(String(32), nullable=False, default="open")  # open / accepted / rejected
    review_note = Column(Text, nullable=False, default="")

    # 复扫标识：规则 + 接口 + 方法 + 参数位置 + 参数名 + 必要上下文
    fingerprint = Column(String(400), nullable=False, index=True)

    evidence_ids = Column(JSON, nullable=False, default=list)
    remediation = Column(Text, nullable=False, default="")
    detail = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, nullable=False, default=_now)

    task = relationship("ScanTask", back_populates="findings")
    evidence = relationship("Evidence", back_populates="finding")


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(String(32), primary_key=True, default=_uuid)
    task_id = Column(String(32), ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(32), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True, index=True)

    probe_id = Column(String(64), nullable=False, index=True)   # 唯一探测编号
    kind = Column(String(32), nullable=False, default="http")   # http / browser / callback / diff
    label = Column(String(200), nullable=False, default="")

    request_summary = Column(JSON, nullable=False, default=dict)   # 方法/URL/参数/头（脱敏）
    response_snippet = Column(Text, nullable=False, default="")    # 截断且转义前的原文片段
    diff_summary = Column(Text, nullable=False, default="")
    extra = Column(JSON, nullable=False, default=dict)             # 浏览器/回调附加信息
    created_at = Column(DateTime, nullable=False, default=_now)

    task = relationship("ScanTask", back_populates="evidence")
    finding = relationship("Finding", back_populates="evidence")
