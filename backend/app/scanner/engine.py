"""扫描引擎：采集 → 基线 → 插件调度 → 结果落库。

第一阶段（本版本）：
- 从 target.base_url / entry_urls 采集 HTML 链接与普通表单
- 接受用户内联的请求模板
- 对每个 (模板, 参数) 采基线并按任务启用的模块调用插件
- 发现去重、证据保存、请求预算与取消检查
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from .baseline import collect_baseline
from .browser import BrowserUnavailable, BrowserValidator
from .auth import AuthConfig, AuthError, AuthSession
from .callback import CallbackServer, build_oob_provider
from .crawler import CrawlResult, crawl
from .http_client import (
    BudgetExhausted,
    HttpClient,
    ScopeLimits,
    ScopeViolation,
    SessionExpired,
    TaskCancelled,
)
from .safety import StateChangingBlocked, classify, is_allowlisted, is_hard_denied, normalize_prefixes
from .models import (
    Confidence,
    EvidenceRecord,
    FindingRecord,
    FindingStatus,
    HTTPResponse,
    ModuleStatus,
    ParamLocation,
    ParameterRef,
    PluginResult,
    RequestTemplate,
    ScanContext,
    Severity,
    new_id,
)
from .plugins import get_plugin, load_builtin_plugins, plugin_class


@dataclass
class EngineOutcome:
    status: str                                   # completed / failed / cancelled / interrupted
    phase: str = "report"
    crawl: Optional[CrawlResult] = None
    module_results: Dict[str, PluginResult] = field(default_factory=dict)
    findings: List[FindingRecord] = field(default_factory=list)
    evidence: List[EvidenceRecord] = field(default_factory=list)
    request_count: int = 0
    input_point_total: int = 0
    input_point_done: int = 0
    errors: List[str] = field(default_factory=list)
    unsupported: List[str] = field(default_factory=list)
    auth_status: str = "none"                     # none / ok / failed / expired
    auth_detail: str = ""
    retry_count: int = 0
    throttled_count: int = 0
    session_refreshes: int = 0
    skipped_stateful: List[str] = field(default_factory=list)
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None


LEVEL_ORDER = {"high": 3, "medium": 2, "low": 1}
LEVEL_LABEL = {"high": "高", "medium": "中", "low": "低"}


def _account_level(item: Dict[str, Any]) -> str:
    level = str(item.get("level") or "").lower()
    if level in LEVEL_ORDER:
        return level
    if item.get("primary"):      # 兼容旧字段
        return "high"
    return "low"


def _parse_accounts(limits: Dict[str, Any]) -> List[Dict[str, Any]]:
    """解析多账号配置；权限由 level（high/medium/low）决定。

    - 权限最高的账号作为主账号（用于采集与常规检测），同级取第一个；
    - 兼容旧的单账号 limits.login。
    """
    raw = limits.get("accounts") or []
    entries: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            continue
        cfg_raw = dict(item)
        cfg_raw.setdefault("auto_discover", True)
        entries.append({
            "name": str(item.get("name") or f"account{idx + 1}"),
            "anonymous": bool(item.get("anonymous")),
            "level": _account_level(item),
            "primary": False,
            "config": AuthConfig.from_dict(cfg_raw),
        })
    if not entries and limits.get("login"):
        entries.append({
            "name": "primary", "anonymous": False, "level": "high", "primary": True,
            "config": AuthConfig.from_dict(limits["login"]),
        })
    if entries and not any(e["primary"] for e in entries):
        candidates = [e for e in entries if not e["anonymous"]]
        if limits.get("login"):
            entries.insert(0, {
                "name": "primary", "anonymous": False, "level": "high", "primary": True,
                "config": AuthConfig.from_dict(limits["login"]),
            })
        elif candidates:
            top = max(candidates, key=lambda e: LEVEL_ORDER.get(e["level"], 0))
            top["primary"] = True
    return entries


class ScannerEngine:
    def __init__(
        self,
        task_id: str,
        base_url: str,
        target_name: str,
        modules: List[str],
        entry_urls: List[str],
        inline_templates: List[Dict[str, Any]],
        limits: Dict[str, Any],
        scope: ScopeLimits,
        session_headers: Dict[str, str],
        *,
        browser_enabled: bool = True,
        on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
        cancel_signal: Optional[Callable[[], bool]] = None,
    ) -> None:
        self.task_id = task_id
        self.base_url = base_url
        self.target_name = target_name
        self.modules = modules
        self.entry_urls = entry_urls if entry_urls is not None else [base_url]
        self.inline_templates = inline_templates or []
        self.limits = limits
        self.scope = scope
        self.session_headers = session_headers
        self.browser_enabled = browser_enabled
        self.on_progress = on_progress
        self.cancel_signal = cancel_signal
        # 多账号：limits.accounts 优先；兼容旧的单账号 limits.login
        self.accounts = _parse_accounts(limits)
        primary = next((a for a in self.accounts if a["primary"]), None)
        self.primary_level = primary["level"] if primary else "high"
        self.auth_config = (primary["config"] if primary
                            else AuthConfig.from_dict(limits.get("login") or None))
        self._secondary_sessions: List[Any] = []
        self._authz_accounts: List[Dict[str, Any]] = []
        self._endpoints: List[str] = []
        self.auth = AuthSession(
            self.auth_config,
            base_url,
            verify_tls=scope.verify_tls,
            proxy=limits.get("proxy", ""),
        )

        load_builtin_plugins()
        self.client = HttpClient(
            scope,
            session_headers=session_headers,
            rate_per_second=limits.get("rate_per_second", 2.0),
            connect_timeout=limits.get("connect_timeout", 5.0),
            read_timeout=limits.get("read_timeout", 10.0),
            request_budget=limits.get("request_budget", 500),
            cancel_signal=cancel_signal,
            proxy=limits.get("proxy", ""),
            auth=self.auth if self.auth.enabled else None,
            block_stateful=not bool(limits.get("allow_stateful")),
            allowed_stateful_prefixes=normalize_prefixes(
                limits.get("allowed_stateful_paths") or ()),
            # 会话刷新后同步浏览器侧 Cookie，避免后续 Playwright 验证仍带过期会话
            on_session_refresh=self._sync_browser_session,
        )
        self.browser: Optional[BrowserValidator] = None
        self.callback: Optional[CallbackServer] = None
        self._browser_available = False
        self._browser_error = ""
        self._seen_findings = set()      # (category|url|method|location|name) 去重
        self._findings: List[FindingRecord] = []
        self._evidence: List[EvidenceRecord] = []
        self._module_results: Dict[str, PluginResult] = {}
        self._baseline_cache: Dict[str, Any] = {}
        self._skipped_stateful: List[str] = []   # 因副作用被跳过的请求
        self._skipped_locations: set = set()     # 因模块不支持被跳过的参数位置
        self._module_had_failure: set = set()
        self._module_had_partial: set = set()

    # -- 生命周期 --------------------------------------------------------
    def close(self) -> None:
        if self.browser is not None:
            self.browser.close()
        if self.callback is not None:
            self.callback.stop()
            self.callback = None
        self.auth.close()
        for session in self._secondary_sessions:
            try:
                session.close()
            except Exception:
                pass
        self._secondary_sessions = []
        self.client.close()

    def cancelled(self) -> bool:
        if self.cancel_signal is None:
            return False
        try:
            return bool(self.cancel_signal())
        except Exception:
            return False

    def _progress(self, **kwargs) -> None:
        if self.on_progress:
            try:
                self.on_progress(kwargs)
            except Exception:
                pass

    # -- 浏览器 ----------------------------------------------------------
    def _sync_browser_session(self, headers: Dict[str, str]) -> None:
        if self.browser is not None and headers:
            self.browser.refresh_session_headers(headers)

    def _ensure_callback(self) -> Optional[CallbackServer]:
        """SSRF 用的回调服务：整个任务复用一个实例。"""
        if self.callback is None:
            try:
                self.callback = CallbackServer()
            except Exception as exc:  # noqa: BLE001
                outcome_notes = f"callback server 启动失败: {exc}"
                self._skipped_stateful.append(outcome_notes)
                return None
        return self.callback

    def _ensure_browser(self) -> None:
        if self.browser is not None:
            return
        enabled = self.browser_enabled or bool(self.limits.get("render_js"))
        if not enabled:
            return
        from ..config import DATA_DIR
        shot_dir = str(DATA_DIR / "screenshots" / self.task_id)
        self.browser = BrowserValidator(
            self.scope,
            session_headers=self.client.session_header_snapshot() or self.session_headers,
            timeout_ms=self.limits.get("browser_timeout_ms", 15000),
            screenshot_dir=shot_dir,
            proxy=self.limits.get("proxy", ""),
        )
        try:
            self.browser._ensure_browser()  # 提前探测可用性
            self._browser_available = True
        except BrowserUnavailable as exc:
            self._browser_error = str(exc)
            self._browser_available = False

    # -- 主流程 ----------------------------------------------------------
    def run(self) -> EngineOutcome:
        started = datetime.utcnow()
        outcome = EngineOutcome(status="completed", started_at=started)
        for module in self.modules:
            self._module_results[module] = PluginResult(
                module=module, status=ModuleStatus.PENDING
            )

        try:
            # 0) 认证：有配置就先建会话；失败则记录为任务级失败，不做无效扫描
            if self.auth.enabled:
                self._progress(phase="auth", status="running")
                try:
                    self.auth.establish()
                    outcome.auth_status = "ok"
                    if self.auth.discovery:
                        kinds = [s.get("kind", "form") for s in self.auth.discovery]
                        outcome.auth_detail = f"自动发现 {len(kinds)} 步：{kinds}"
                    else:
                        outcome.auth_detail = f"显式步骤 {len(self.auth_config.steps)} 个"
                except AuthError as exc:
                    outcome.auth_status = "failed"
                    outcome.auth_detail = str(exc)[:500]
                    for module in self.modules:
                        self._module_results[module] = PluginResult(
                            module=module, status=ModuleStatus.FAILED,
                            error=f"认证失败：{exc}",
                        )
                    outcome.errors.append(f"auth failed: {exc}")
                    return self._finalize(outcome, "failed", started)
            else:
                outcome.auth_status = "none"

            # 1) 采集
            self._progress(phase="crawl", status="running")
            templates = self._collect()
            self._endpoints = self._collect_endpoints(templates)
            if "authz" in self.modules:
                self._prepare_authz_accounts(outcome)
            outcome.crawl = self._crawl_result
            if self.cancelled():
                return self._finalize(outcome, "cancelled", started)

            # 2) 组装输入点
            points = self._build_points(templates)
            outcome.input_point_total = len(points)
            self._progress(phase="detect", status="running", input_point_total=len(points),
                           input_point_done=0, request_count=self.client.request_count)

            if not points:
                reason = "未发现可测试输入点（无 GET 参数或普通表单）"
                if self._crawl_result is not None:
                    reason += (f"；采集首页 {len(self._crawl_result.pages)} 个、"
                               f"失败 {len(self._crawl_result.failures)} 个")
                    if self._crawl_result.failures:
                        reason += f"；示例失败：{self._crawl_result.failures[0][:160]}"
                for module in self.modules:
                    module_cls = plugin_class(module)
                    if module_cls is not None and getattr(module_cls, "task_level", False):
                        continue  # 任务级模块不依赖输入点，交给 _run_task_level_modules
                    self._module_results[module] = PluginResult(
                        module=module,
                        status=ModuleStatus.UNSUPPORTED,
                        unsupported_reason=reason,
                    )
                outcome.unsupported.append(reason)
                self._run_task_level_modules(outcome)
                return self._finalize(outcome, "completed", started)

            self._ensure_browser()
            if "xss" in self.modules and not self._browser_available:
                outcome.unsupported.append(f"browser unavailable: {self._browser_error}")

            # 3) 逐点执行
            outcome.input_point_done = 0
            consecutive_failures = 0
            for idx, (template, param) in enumerate(points, start=1):
                if self.cancelled():
                    return self._finalize(outcome, "cancelled", started)
                if self.client.remaining_budget() <= 0:
                    outcome.errors.append("request budget exhausted; remaining points not executed")
                    break
                try:
                    self._scan_point(template, param, outcome)
                    consecutive_failures = 0
                except (TaskCancelled, BudgetExhausted):
                    if self.cancelled():
                        return self._finalize(outcome, "cancelled", started)
                    outcome.errors.append("request budget exhausted during point execution")
                    break
                except ScopeViolation as exc:
                    outcome.unsupported.append(str(exc))
                except StateChangingBlocked as exc:
                    # 副作用拦截：只跳过这一个输入点，不算失败，不影响其它点
                    self._skipped_stateful.append(str(exc))
                except SessionExpired as exc:
                    # 尝试重建会话一次；仍失败则停止，避免把“登录失效”当成“无漏洞”
                    outcome.auth_status = "expired"
                    outcome.auth_detail = str(exc)[:500]
                    if not self.client.refresh_session():
                        outcome.errors.append(
                            f"session expired and refresh failed at {template.url} [{param.key()}]"
                        )
                        break
                    outcome.errors.append(f"session refreshed at {template.url} [{param.key()}]")
                    try:
                        self._scan_point(template, param, outcome)
                        consecutive_failures = 0
                    except Exception as retry_exc:  # noqa: BLE001
                        consecutive_failures += 1
                        outcome.errors.append(
                            f"{template.url} [{param.key()}]: {type(retry_exc).__name__}: {retry_exc}"
                        )
                except Exception as exc:  # noqa: BLE001
                    consecutive_failures += 1
                    outcome.errors.append(f"{template.url} [{param.key()}]: {type(exc).__name__}: {exc}")
                    # 连续多次失败说明目标/网络整体不可用：停止而不是继续空转
                    if consecutive_failures >= max(3, int(self.limits.get("max_consecutive_failures", 5))):
                        outcome.errors.append(
                            f"连续 {consecutive_failures} 个输入点执行失败，提前终止；剩余项目未执行"
                        )
                        break
                outcome.input_point_done = idx
                self._progress(phase="detect", status="running",
                               input_point_total=len(points), input_point_done=idx,
                               request_count=self.client.request_count,
                               finding_count=len(self._findings))

            self._run_task_level_modules(outcome)

            status = "completed"
            if any(r.status == ModuleStatus.FAILED for r in self._module_results.values()):
                status = "failed" if all(r.status == ModuleStatus.FAILED for r in self._module_results.values()) else "completed"
            return self._finalize(outcome, status, started)

        except Exception as exc:  # noqa: BLE001
            outcome.errors.append(f"engine failure: {type(exc).__name__}: {exc}")
            return self._finalize(outcome, "failed", started)

    # -- 采集 ------------------------------------------------------------
    _crawl_result: Optional[CrawlResult] = None

    def _collect(self) -> List[RequestTemplate]:
        templates: List[RequestTemplate] = []
        # 内联模板优先
        for raw in self.inline_templates:
            tpl = self._template_from_dict(raw)
            if tpl is not None:
                templates.append(tpl)

        # 爬虫：需要浏览器渲染时先建浏览器实例
        if self.entry_urls:
            render = bool(self.limits.get("render_js"))
            if render:
                self._ensure_browser()
            self._crawl_result = crawl(
                self.client,
                self.entry_urls,
                self.scope,
                depth=self.limits.get("crawl_depth", 2),
                max_pages=self.limits.get("crawl_max_pages", 30),
                cancel_signal=self.cancel_signal,
                login_paths=self.auth_config.login_paths,
                browser=self.browser if render else None,
                render=render,
                allow_stateful=bool(self.limits.get("allow_stateful")),
                allowlist=normalize_prefixes(self.limits.get("allowed_stateful_paths") or ()),
            )
            self._skipped_stateful.extend(self._crawl_result.skipped_stateful)
            templates.extend(self._crawl_result.templates)
        return templates

    def _template_from_dict(self, raw: Dict[str, Any]) -> Optional[RequestTemplate]:
        url = (raw.get("url") or "").strip()
        if not url:
            return None
        import json as _json
        from urllib.parse import parse_qsl, urlsplit, urlunsplit

        method = (raw.get("method") or "GET").upper()
        headers = dict(raw.get("headers") or {})
        body = raw.get("body") or ""
        content_type = raw.get("content_type") or headers.get("Content-Type", "")

        params: List[ParameterRef] = []
        for p in (raw.get("parameters") or []):
            if isinstance(p, dict) and p.get("name"):
                try:
                    loc = ParamLocation(p.get("location", "query"))
                except ValueError:
                    loc = ParamLocation.QUERY
                params.append(ParameterRef(name=p["name"], location=loc,
                                           original_value=str(p.get("original_value", ""))))

        base_url = url
        if method == "GET" and not params:
            parsed = urlsplit(url)
            pairs = parse_qsl(parsed.query, keep_blank_values=True)
            if pairs:
                params = [ParameterRef(name=k, location=ParamLocation.QUERY, original_value=v)
                          for k, v in pairs]
                base_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))

        if method == "POST" and not params and body:
            if "json" in content_type.lower():
                try:
                    data = _json.loads(body)
                    # 枚举任意层级的标量路径（如 filter.keyword、items[0].id），
                    # 避免只变异顶层字段导致数字型/嵌套 JSON 静默失效。
                    from .mutate import iter_json_scalar_paths
                    params = [
                        ParameterRef(name=path, location=ParamLocation.JSON,
                                     original_value=str(value))
                        for path, value in iter_json_scalar_paths(data)
                        if path
                    ]
                except ValueError:
                    pass
            else:
                from urllib.parse import parse_qsl as _pairs
                params = [ParameterRef(name=k, location=ParamLocation.FORM, original_value=v)
                          for k, v in _pairs(body, keep_blank_values=True)]

        if not self.scope.allows(base_url):
            return None
        return RequestTemplate(method=method, url=base_url, headers=headers, body=body,
                               content_type=content_type, parameters=params, source_url=url)

    # -- 输入点 ----------------------------------------------------------
    def _supported_locations(self) -> set:
        """当前启用模块能处理的位置；其它位置的点不进入探测范围。"""
        locs = set()
        for module in self.modules:
            cls = plugin_class(module)
            if cls is not None:
                locs.update(getattr(cls, "supported_locations", ()))
        return locs

    def _build_points(self, templates: List[RequestTemplate]):
        points = []
        max_params = int(self.limits.get("max_params_per_page", 20))
        supported = self._supported_locations()
        allowlist = normalize_prefixes(self.limits.get("allowed_stateful_paths") or ())
        allow_stateful = bool(self.limits.get("allow_stateful"))
        seen = set()
        for tpl in templates:
            if not self.scope.allows(tpl.url):
                continue

            if is_hard_denied(tpl.url) and not is_allowlisted(tpl.url, allowlist):
                self._skipped_stateful.append(
                    f"{tpl.method} {tpl.url}: credential endpoint (hard-denied)")
                continue

            # 第二道防线：即使模板来自内联配置，写操作也默认拒绝
            ok, reason = classify(tpl.method, tpl.url,
                                  [p.name for p in tpl.parameters], allowlist)
            if not ok and not allow_stateful:
                self._skipped_stateful.append(f"{tpl.method} {tpl.url}: {reason}")
                continue

            usable: List[ParameterRef] = []
            for p in tpl.parameters:
                if supported and p.location not in supported:
                    self._skipped_locations.add(p.location.value)
                    continue
                key = (tpl.method, tpl.url, p.key())
                if key in seen:
                    continue
                seen.add(key)
                usable.append(p)
            for p in usable[:max_params]:
                points.append((tpl, p))
        return points

    # -- 任务级能力（多账号越权） -----------------------------------------
    def _collect_endpoints(self, templates: List[RequestTemplate]) -> List[str]:
        """收集只读端点：采集到的页面 + GET 模板的完整 URL。"""
        from urllib.parse import urlencode

        urls: List[str] = []
        if self._crawl_result is not None:
            urls.extend(self._crawl_result.pages)
        for tpl in templates:
            if tpl.method.upper() != "GET":
                continue
            query = {p.name: p.original_value for p in tpl.parameters
                     if p.location == ParamLocation.QUERY}
            urls.append(tpl.url + ("?" + urlencode(query) if query else ""))
        seen = set()
        out = []
        for url in urls:
            if url in seen or not self.scope.allows(url):
                continue
            seen.add(url)
            out.append(url)
        return out

    def _prepare_authz_accounts(self, outcome: EngineOutcome) -> None:
        """建立次级账号会话（低权限/匿名），供越权比对使用。"""
        for acct in self.accounts:
            if acct["primary"]:
                continue
            if acct["anonymous"]:
                self._authz_accounts.append(
                    {"name": acct["name"], "anonymous": True, "headers": {},
                     "level": "anonymous"})
                continue
            if LEVEL_ORDER.get(acct["level"], 0) >= LEVEL_ORDER.get(self.primary_level, 0):
                # 同级或更高权限的账号无法证明越权，跳过
                continue
            if not acct["config"].enabled:
                continue
            session = AuthSession(acct["config"], self.base_url,
                                  verify_tls=self.scope.verify_tls,
                                  proxy=self.limits.get("proxy", ""))
            try:
                session.establish()
            except Exception as exc:  # noqa: BLE001
                outcome.unsupported.append(
                    f"测试账号 {acct['name']} 登录失败：{type(exc).__name__}: {exc}"[:300])
                session.close()
                continue
            self._secondary_sessions.append(session)
            self._authz_accounts.append(
                {"name": acct["name"], "anonymous": False,
                 "headers": session.headers(), "level": acct["level"]})

    def _run_task_level_modules(self, outcome: EngineOutcome) -> None:
        for module in self.modules:
            cls = plugin_class(module)
            if cls is None or not getattr(cls, "task_level", False):
                continue
            if self.cancelled():
                return
            if self.client.remaining_budget() <= 2:
                outcome.errors.append("request budget exhausted; task-level modules not executed")
                return
            plugin = get_plugin(module)
            ctx = ScanContext(
                task_id=self.task_id,
                target_scope=self.scope,
                request_template=RequestTemplate(
                    method="GET",
                    url=self.entry_urls[0] if self.entry_urls else self.base_url),
                parameter=ParameterRef(name="", location=ParamLocation.QUERY),
                baseline=None,
                session=self.client,
                limits=self.limits,
                cancel_signal=self.cancel_signal,
                probe_prefix=module,
                endpoints=self._endpoints,
                accounts=self._authz_accounts,
            )
            try:
                res = plugin.run(ctx)
            except (TaskCancelled, BudgetExhausted):
                raise
            except Exception as exc:  # noqa: BLE001
                res = PluginResult(module=module, status=ModuleStatus.FAILED,
                                   points_total=1, points_done=0,
                                   error=f"{type(exc).__name__}: {exc}")
            self._merge_module_result(module, res)
            outcome.evidence.extend(ctx.evidence_store)
            self._evidence.extend(ctx.evidence_store)
            for finding in res.findings:
                self._add_finding(finding)

    # -- 单点扫描 --------------------------------------------------------
    def _scan_point(self, template: RequestTemplate, param: ParameterRef,
                    outcome: EngineOutcome) -> None:
        client = self.client
        # 基线按“模板”缓存：同一表单的多个参数共用同一组基线采样，
        # 避免 8 个参数把完全相同的原始请求重发 24 次、白白消耗预算。
        cache_key = "|".join([
            template.method.upper(), template.url, template.body or "",
            ",".join(f"{k}={v}" for k, v in sorted(template.headers.items())),
        ])
        baseline = self._baseline_cache.get(cache_key)
        if baseline is None:
            baseline = collect_baseline(
                client, template, overrides={},
                samples=int(self.limits.get("baseline_samples", 3)),
            )
            if baseline.ok:
                self._baseline_cache[cache_key] = baseline
        # 基线失败不再中断整轮：记录为“无法判断”而不是抛错，
        # 否则一个坏输入点会连带跳过其余可测点。
        if not baseline.ok:
            reason = "baseline unavailable"
            if baseline.samples and baseline.samples[0].error:
                reason = f"baseline error: {baseline.samples[0].error[:200]}"
            outcome.unsupported.append(f"{template.url} [{param.key()}]: {reason}")
            for module in self.modules:
                self._merge_module_result(module, PluginResult(
                    module=module, status=ModuleStatus.FAILED,
                    points_total=1, points_done=0, error=reason[:500],
                ))
            return

        probe_prefix = f"{param.location.value}-{param.name}"

        for module in self.modules:
            module_cls = plugin_class(module)
            if module_cls is not None and getattr(module_cls, "task_level", False):
                continue
            if self.cancelled():
                raise TaskCancelled("cancelled")
            if client.remaining_budget() <= 0:
                raise BudgetExhausted("budget exhausted")
            plugin_kwargs: Dict[str, Any] = {}
            if module == "xss":
                plugin_kwargs["browser"] = self.browser
            elif module == "ssrf":
                plugin_kwargs["callback"] = self._ensure_callback()
                plugin_kwargs["oob"] = build_oob_provider(
                    self.limits.get("oob"), self.callback)
            plugin = get_plugin(module, **plugin_kwargs)
            ctx = ScanContext(
                task_id=self.task_id,
                target_scope=self.scope,
                request_template=template,
                parameter=param,
                baseline=baseline,
                session=client,
                limits=self.limits,
                cancel_signal=self.cancel_signal,
                probe_prefix=probe_prefix,
            )
            if not plugin.supports(ctx):
                self._merge_module_result(plugin.name, PluginResult(
                    module=plugin.name, status=ModuleStatus.UNSUPPORTED,
                    points_total=1, points_done=0, points_unsupported=1,
                    unsupported_reason=f"location {param.location.value} not supported",
                ))
                continue
            try:
                res = plugin.run(ctx)
            except (TaskCancelled, BudgetExhausted):
                raise
            except Exception as exc:  # noqa: BLE001
                res = PluginResult(module=plugin.name, status=ModuleStatus.FAILED,
                                   points_total=1, points_done=0,
                                   error=f"{type(exc).__name__}: {exc}")
            if module == "xss" and self.browser is not None:
                # 浏览器不可用时依然执行插件（会降级为“反射线索”）
                pass
            self._merge_module_result(plugin.name, res)
            outcome.evidence.extend(ctx.evidence_store)
            self._evidence.extend(ctx.evidence_store)
            for finding in res.findings:
                self._add_finding(finding)

    # -- 结果合并 --------------------------------------------------------
    def _merge_module_result(self, module: str, res: PluginResult) -> None:
        """只累加计数，最终状态在收尾时按“实际覆盖情况”统一计算。

        旧实现用状态优先级合并，导致 1 个不支持的参数位置（如文件上传框）
        会把 20 个已测点的模块整体标成 unsupported，报告严重失真。
        """
        cur = self._module_results.get(module)
        if cur is None:
            self._module_results[module] = res
            return
        cur.points_total += res.points_total
        cur.points_done += res.points_done
        cur.points_unsupported += res.points_unsupported
        cur.requests_made += res.requests_made
        cur.findings.extend(res.findings)
        if res.unsupported_reason and not cur.unsupported_reason:
            cur.unsupported_reason = res.unsupported_reason
        if res.error and not cur.error:
            cur.error = res.error
        # 记录是否出现过失败/部分完成（用布尔标记，不直接改状态）
        if res.status == ModuleStatus.FAILED:
            self._module_had_failure.add(module)
        elif res.status in (ModuleStatus.PARTIAL, ModuleStatus.UNSUPPORTED):
            self._module_had_partial.add(module)

    def _aggregate_status(self, res: PluginResult) -> ModuleStatus:
        """按计数推断模块状态，而不是按单点最差值。"""
        done = res.points_done
        unsupported = res.points_unsupported
        had_failure = res.module in self._module_had_failure
        had_partial = res.module in self._module_had_partial

        if done == 0 and unsupported > 0:
            return ModuleStatus.UNSUPPORTED
        if done == 0 and (had_failure or res.error):
            return ModuleStatus.FAILED
        if done > 0 and (unsupported > 0 or had_partial or had_failure or res.error):
            return ModuleStatus.PARTIAL
        if done > 0:
            return ModuleStatus.COMPLETED
        return ModuleStatus.UNSUPPORTED

    def _add_finding(self, finding: FindingRecord) -> None:
        key = finding.dedupe_key()
        if key in self._seen_findings:
            return
        self._seen_findings.add(key)
        self._findings.append(finding)

    # -- 收尾 ------------------------------------------------------------
    def _finalize(self, outcome: EngineOutcome, status: str, started: datetime) -> EngineOutcome:
        # 按实际覆盖情况重算模块状态（替代逐点最差值）
        for module, res in self._module_results.items():
            if res.status == ModuleStatus.CANCELLED:
                continue
            if res.points_total == 0 and not res.error:
                # 模块根本没有执行到任何输入点
                res.status = ModuleStatus.UNSUPPORTED
            else:
                res.status = self._aggregate_status(res)

        # 把“被跳过的请求”写进结果，报告里能看出覆盖范围的缺口
        if self._skipped_stateful:
            uniq = list(dict.fromkeys(self._skipped_stateful))
            outcome.skipped_stateful = uniq
            outcome.unsupported.append(
                f"{len(uniq)} 个写操作/非幂等请求已跳过（默认不探测有副作用的接口）：{uniq[0]}"
            )
        if self._skipped_locations:
            outcome.unsupported.append(
                "以下参数位置当前模块不支持，已跳过："
                + ", ".join(sorted(self._skipped_locations))
            )

        outcome.status = status
        outcome.phase = "report"
        outcome.findings = list(self._findings)
        outcome.evidence = list(self._evidence)
        outcome.module_results = dict(self._module_results)
        outcome.request_count = self.client.request_count
        outcome.retry_count = self.client.retry_count
        outcome.throttled_count = self.client.throttled_count
        outcome.session_refreshes = self.client.session_refreshes
        outcome.finished_at = datetime.utcnow()
        self.close()
        self._progress(phase="report", status=status,
                       input_point_total=outcome.input_point_total,
                       input_point_done=outcome.input_point_done,
                       request_count=self.client.request_count,
                       finding_count=len(self._findings))
        return outcome