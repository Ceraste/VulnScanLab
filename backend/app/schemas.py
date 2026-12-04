"""API 请求/响应数据结构。"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------- targets
class AllowedHost(BaseModel):
    host: str
    port: Optional[int] = None


class TargetCreate(BaseModel):
    name: str = ""
    base_url: str
    allowed_hosts: List[AllowedHost] = Field(default_factory=list)
    allowed_path_prefixes: List[str] = Field(default_factory=lambda: ["/"])
    max_requests_per_second: Optional[float] = None
    session_headers: Dict[str, str] = Field(default_factory=dict)
    verify_tls: bool = True
    description: str = ""

    @field_validator("base_url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        value = value.strip()
        if not (value.startswith("http://") or value.startswith("https://")):
            raise ValueError("base_url must start with http:// or https://")
        return value


class TargetOut(BaseModel):
    id: str
    name: str
    base_url: str
    allowed_hosts: List[Dict[str, Any]]
    allowed_path_prefixes: List[str]
    max_requests_per_second: Optional[float]
    verify_tls: bool
    description: str
    created_at: datetime
    # 认证信息不回传明文，只给是否配置
    session_header_names: List[str] = Field(default_factory=list)

    class Config:
        from_attributes = True


# ---------------------------------------------------------------- templates
class ParamIn(BaseModel):
    name: str
    location: str = "query"
    original_value: str = ""


class TemplateIn(BaseModel):
    method: str = "GET"
    url: str
    headers: Dict[str, str] = Field(default_factory=dict)
    body: str = ""
    content_type: str = ""
    parameters: List[ParamIn] = Field(default_factory=list)


class AuthStepIn(BaseModel):
    type: str = "form"                       # form / get / header
    path: str = ""
    method: str = "POST"
    fields: Dict[str, str] = Field(default_factory=dict)
    headers: Dict[str, str] = Field(default_factory=dict)


class LoginConfigIn(BaseModel):
    """认证配置。推荐只给用户名/密码，由扫描器自动发现登录表单。"""
    # 自动发现（目标无关）
    auto_discover: Optional[bool] = None
    username: Optional[str] = None
    password: Optional[str] = None
    extra_fields: Dict[str, str] = Field(default_factory=dict)
    verify_paths: List[str] = Field(default_factory=list)
    # 显式步骤（自动发现失败时兜底）
    steps: List[AuthStepIn] = Field(default_factory=list)
    login_paths: List[str] = Field(default_factory=list)
    failure_markers: List[str] = Field(default_factory=list)
    capture_headers: List[str] = Field(default_factory=list)


class UploadConfigIn(BaseModel):
    """文件上传检测策略：业务允许的类型 + 结果位置 + 清理方式。"""
    allowed_extensions: List[str] = Field(default_factory=list)
    blocked_extensions: List[str] = Field(default_factory=list)
    field: str = ""
    result_url_template: str = ""      # 如 /uploads/{name}
    cleanup_url_template: str = ""     # 如 /file/delete?name={name}
    cleanup_method: str = "GET"
    failure_markers: List[str] = Field(default_factory=list)
    success_markers: List[str] = Field(default_factory=list)   # “上传成功”类提示，优先于失败标记


class CsrfConfigIn(BaseModel):
    """CSRF 检测：读取状态的地址 + 可恢复的探针字段。"""
    read_url: str = ""
    probe_field: str = ""
    probe_value_template: str = "vs-{token}@example.test"
    restore_value: str = ""
    token_field: str = ""
    origin: str = "https://evil.example"
    append_only: bool = False          # 追加型接口（发布/留言）：无法自动恢复测试数据


class LimitsIn(BaseModel):
    rate_per_second: Optional[float] = None
    crawl_depth: Optional[int] = None
    crawl_max_pages: Optional[int] = None
    request_budget: Optional[int] = None
    baseline_samples: Optional[int] = None
    browser_timeout_ms: Optional[int] = None
    proxy: Optional[str] = None       # 显式代理，如 http://127.0.0.1:8080（不读取系统代理）
    login: Optional[LoginConfigIn] = None
    max_consecutive_failures: Optional[int] = None
    render_js: Optional[bool] = None   # 用浏览器渲染后再采集（SPA 站点）
    upload: Optional[UploadConfigIn] = None
    csrf: Optional[CsrfConfigIn] = None
    ssrf_wait_seconds: Optional[float] = None
    connect_timeout: Optional[float] = None
    read_timeout: Optional[float] = None
    max_params_per_page: Optional[int] = None
    sqli_max_styles: Optional[int] = None
    sqli_time_based: Optional[bool] = None
    sqli_time_delay: Optional[float] = None
    xss_dom: Optional[bool] = None
    # 存储型 XSS：提交 → 回读 → 浏览器执行验证
    xss_stored: Optional[bool] = None
    xss_stored_read_path: Optional[str] = None
    oob: Optional[Dict[str, Any]] = None             # 带外检测（SSRF 回连）配置
    accounts: Optional[List[Dict[str, Any]]] = None  # 多账号：name/username/password/primary/anonymous
    authz: Optional[Dict[str, Any]] = None           # 越权比对：max_endpoints / similarity_threshold
    # 副作用控制：默认只探测幂等请求；写操作需显式放行
    allow_stateful: Optional[bool] = None
    allowed_stateful_paths: Optional[List[str]] = None


# ---------------------------------------------------------------- tasks
class TaskCreate(BaseModel):
    target_id: str
    modules: List[str] = Field(default_factory=lambda: ["sqli", "xss"])
    entry_urls: List[str] = Field(default_factory=list)
    request_templates: List[TemplateIn] = Field(default_factory=list)
    limits: LimitsIn = Field(default_factory=LimitsIn)

    @field_validator("modules")
    @classmethod
    def _known_modules(cls, value: List[str]) -> List[str]:
        known = {"sqli", "xss", "upload", "csrf", "ssrf", "authz"}
        unknown = [m for m in value if m not in known]
        if unknown:
            raise ValueError(f"unknown modules: {unknown}")
        return value


class TaskOut(BaseModel):
    id: str
    target_id: str
    target_name: str = ""
    modules: List[str]
    status: str
    phase: str
    error: str
    request_count: int
    input_point_total: int
    input_point_done: int
    finding_count: int
    auth_status: str = "none"
    auth_detail: str = ""
    retry_count: int = 0
    throttled_count: int = 0
    session_refreshes: int = 0
    notes: str = ""
    heartbeat_at: Optional[datetime]
    started_at: Optional[datetime]
    finished_at: Optional[datetime]
    created_at: datetime


class ModuleRunOut(BaseModel):
    module: str
    status: str
    points_total: int
    points_done: int
    points_unsupported: int
    requests_made: int
    findings_count: int
    unsupported_reason: str
    error: str

    class Config:
        from_attributes = True


class TaskDetail(TaskOut):
    module_runs: List[ModuleRunOut] = Field(default_factory=list)


# ---------------------------------------------------------------- findings
class EvidenceOut(BaseModel):
    id: str
    probe_id: str
    kind: str
    label: str
    request_summary: Dict[str, Any]
    response_snippet: str
    diff_summary: str
    extra: Dict[str, Any]

    class Config:
        from_attributes = True


class FindingOut(BaseModel):
    id: str
    task_id: str
    rule_id: str
    category: str
    title: str
    url: str
    method: str
    parameter_location: str
    parameter_name: str
    severity: str
    confidence: str
    status: str
    review_status: str
    review_note: str = ""
    fingerprint: str
    remediation: str
    detail: Dict[str, Any]
    created_at: datetime

    class Config:
        from_attributes = True


class FindingDetail(FindingOut):
    evidence: List[EvidenceOut] = Field(default_factory=list)


class ReviewUpdate(BaseModel):
    review_status: str = Field(pattern="^(open|accepted|rejected)$")
    review_note: Optional[str] = None


class AuthTestIn(BaseModel):
    """登录测试请求体（与任务 limits.login 同构）。"""
    username: str = ""
    password: str = ""
    extra_fields: Dict[str, str] = Field(default_factory=dict)
    login_paths: List[str] = Field(default_factory=list)
    steps: List[AuthStepIn] = Field(default_factory=list)


class AuthTestOut(BaseModel):
    ok: bool
    detail: str
    cookie_names: List[str] = Field(default_factory=list)
    header_names: List[str] = Field(default_factory=list)
    discovery: List[Dict[str, Any]] = Field(default_factory=list)


class CompareFindingOut(BaseModel):
    id: str
    category: str
    title: str
    url: str
    parameter_location: str
    parameter_name: str
    severity: str
    confidence: str
    status: str
    fingerprint: str


class CompareOut(BaseModel):
    base_task: str
    other_task: str
    total_base: int
    total_other: int
    new: List[CompareFindingOut] = Field(default_factory=list)
    fixed: List[CompareFindingOut] = Field(default_factory=list)
    still_present: List[CompareFindingOut] = Field(default_factory=list)


# ---------------------------------------------------------------- misc
class PluginInfo(BaseModel):
    name: str
    title: str
    version: str
    supported_locations: List[str]
    implemented: bool


class HealthOut(BaseModel):
    status: str
    version: str
    browser_available: bool = False
    auth_required: bool = False