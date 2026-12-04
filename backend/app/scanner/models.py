"""纯 Python 数据模型（与 ORM 解耦），供扫描引擎和插件使用。

对应 md 第 13 节：RequestTemplate、ParameterLocation、Finding、Evidence、PluginResult。
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ParamLocation(str, Enum):
    QUERY = "query"
    FORM = "form"
    JSON = "json"
    UPLOAD = "upload"
    HEADER = "header"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FindingStatus(str, Enum):
    CONFIRMED = "confirmed"
    LEAD = "lead"
    UNSUPPORTED = "unsupported"


class ModuleStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"
    UNSUPPORTED = "unsupported"


def new_id(prefix: str = "") -> str:
    uid = uuid.uuid4().hex[:12]
    return f"{prefix}{uid}" if prefix else uid


@dataclass
class ParameterRef:
    name: str
    location: ParamLocation
    original_value: str = ""
    # 原值为空时由页面内容推导出的“种子值”，用于让基线拿到非空业务结果
    seeded: bool = False

    def key(self) -> str:
        return f"{self.location.value}:{self.name}"


@dataclass
class RequestTemplate:
    """一次可复放的请求。"""

    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    content_type: str = ""
    parameters: List[ParameterRef] = field(default_factory=list)
    # 采集来源页面，便于报告定位
    source_url: str = ""

    def param(self, location: ParamLocation, name: str) -> Optional[ParameterRef]:
        for p in self.parameters:
            if p.location == location and p.name == name:
                return p
        return None


@dataclass
class HTTPResponse:
    status_code: int
    headers: Dict[str, str]
    text: str
    elapsed_ms: float
    url: str
    error: Optional[str] = None
    content_type: str = ""

    @property
    def ok(self) -> bool:
        return self.error is None and self.status_code > 0

    def snippet(self, limit: int = 1500, anchor: str = "") -> str:
        """返回响应片段；若给出 anchor，则截取锚点附近内容。"""
        text = self.text or ""
        if anchor:
            idx = text.find(anchor)
            if idx >= 0:
                start = max(0, idx - 400)
                return text[start:start + limit]
        return text[:limit]


@dataclass
class EvidenceRecord:
    probe_id: str
    kind: str = "http"                       # http / browser / callback / diff
    label: str = ""
    request_summary: Dict[str, Any] = field(default_factory=dict)
    response_snippet: str = ""
    diff_summary: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FindingRecord:
    rule_id: str
    category: str
    title: str
    url: str
    method: str
    parameter_location: ParamLocation
    parameter_name: str
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.LOW
    status: FindingStatus = FindingStatus.LEAD
    remediation: str = ""
    detail: Dict[str, Any] = field(default_factory=dict)
    evidence: List[EvidenceRecord] = field(default_factory=list)

    def fingerprint(self) -> str:
        ctx = self.detail.get("context", "")
        return "|".join(
            [
                self.rule_id,
                self.url.split("?")[0],
                self.method.upper(),
                self.parameter_location.value,
                self.parameter_name,
                str(ctx),
            ]
        )[:400]

    def dedupe_key(self) -> str:
        return "|".join([self.category, self.url.split("?")[0], self.method.upper(),
                         self.parameter_location.value, self.parameter_name])


@dataclass
class PluginResult:
    module: str
    findings: List[FindingRecord] = field(default_factory=list)
    status: ModuleStatus = ModuleStatus.COMPLETED
    points_total: int = 0
    points_done: int = 0
    points_unsupported: int = 0
    requests_made: int = 0
    unsupported_reason: str = ""
    error: str = ""


@dataclass
class ScanContext:
    """插件执行上下文（md 11.2）。"""

    task_id: str
    target_scope: Any                        # scanner.http_client.ScopeLimits
    request_template: RequestTemplate
    parameter: ParameterRef
    baseline: Any                            # scanner.baseline.BaselineSample
    session: Any                             # scanner.http_client.HttpClient
    limits: Dict[str, Any] = field(default_factory=dict)
    cancel_signal: Any = None                # callable() -> bool
    evidence_store: List[EvidenceRecord] = field(default_factory=list)
    probe_prefix: str = ""
    # 任务级插件可用：本次扫描发现的端点与可用的测试账号会话
    endpoints: List[str] = field(default_factory=list)
    accounts: List[Dict[str, Any]] = field(default_factory=list)

    def cancelled(self) -> bool:
        if self.cancel_signal is None:
            return False
        try:
            return bool(self.cancel_signal())
        except Exception:
            return False
