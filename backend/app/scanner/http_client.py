"""HTTP 客户端：会话、超时、范围校验、限速、请求预算。

所有对外请求都经此层，保证：
- 只访问允许的主机/端口/路径前缀（含重定向后的 URL 与浏览器导航）
- 每秒请求数受限
- 每任务请求预算（用尽后不再发请求，记录原因）
- 认证信息不进入日志与证据（脱敏）
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

import httpx

from .auth import AuthSession, detect_session_expiry, merge_session_headers
from .models import HTTPResponse, RequestTemplate
from .safety import StateChangingBlocked, classify, is_allowlisted, is_hard_denied, normalize_prefixes

REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class ScopeViolation(Exception):
    pass


class BudgetExhausted(Exception):
    pass


class TaskCancelled(Exception):
    pass


class SessionExpired(Exception):
    """会话失效：响应被重定向到登录页。"""


RATE_LIMIT_STATUSES = {429, 503}
TRANSIENT_ERRORS = (
    httpx.ConnectError,
    httpx.ReadTimeout,
    httpx.ConnectTimeout,
    httpx.WriteTimeout,
    httpx.PoolTimeout,
    httpx.RemoteProtocolError,
)


@dataclass
class ScopeLimits:
    """目标范围约束。

    hosts 中 port 为 None 表示“任意端口”，并使用通配符匹配主机名：
    - `*.example.com` 匹配 example.com 及其所有子域名
    - `example.com`   同时匹配 example.com 与 www.example.com（常见部署习惯）
    这样可覆盖 http→https、apex→www、CDN 域名等真实跳转，而不必逐条列举。
    """

    hosts: List[Tuple[str, Optional[int]]] = field(default_factory=list)
    path_prefixes: List[str] = field(default_factory=lambda: ["/"])
    verify_tls: bool = True

    @classmethod
    def from_target(cls, target: Any) -> "ScopeLimits":
        hosts = []
        for h in (target.allowed_hosts or []):
            if isinstance(h, dict):
                hosts.append((str(h.get("host", "")).lower(), h.get("port")))
            elif isinstance(h, str):
                hosts.append((h.lower(), None))
        if not hosts:
            parsed = urlsplit(target.base_url)
            hostname = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            # 自动放行 www./裸域 的等价形式，避免被迫手工列举
            hosts.append((hostname, None))
            if hostname.startswith("www."):
                hosts.append((hostname[4:], None))
        prefixes = target.allowed_path_prefixes or ["/"]
        return cls(hosts=hosts, path_prefixes=list(prefixes), verify_tls=getattr(target, "verify_tls", True))

    @staticmethod
    def _host_matches(pattern: str, hostname: str) -> bool:
        pattern = (pattern or "").lower().strip()
        hostname = (hostname or "").lower()
        if not pattern or not hostname:
            return False
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            return hostname.endswith(suffix) or hostname == suffix[1:]
        if pattern == hostname:
            return True
        # 裸域模式同时匹配 www（反之亦然）
        if hostname == "www." + pattern:
            return True
        if pattern == "www." + hostname:
            return True
        return False

    def allows(self, url: str) -> bool:
        try:
            parsed = urlsplit(url)
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https"):
            return False
        try:
            hostname = (parsed.hostname or "").lower()
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False
        host_ok = any(
            self._host_matches(host, hostname) and (allowed_port is None or int(allowed_port) == port)
            for host, allowed_port in self.hosts
        )
        if not host_ok:
            return False
        path = parsed.path or "/"
        return any(path.startswith(prefix) for prefix in self.path_prefixes)

    def describe(self) -> Dict[str, Any]:
        return {
            "hosts": [{"host": h, "port": p} for h, p in self.hosts],
            "path_prefixes": list(self.path_prefixes),
        }


class RateLimiter:
    def __init__(self, rate_per_second: float) -> None:
        self.interval = 1.0 / rate_per_second if rate_per_second and rate_per_second > 0 else 0.0
        self._last = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        if self.interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            delay = self.interval - (now - self._last)
            if delay > 0:
                time.sleep(delay)
                now = time.monotonic()
            self._last = now


SENSITIVE_HEADERS = {"cookie", "authorization", "set-cookie", "x-api-key", "proxy-authorization"}


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for key, value in (headers or {}).items():
        if key.lower() in SENSITIVE_HEADERS:
            out[key] = "***redacted***"
        else:
            out[key] = value
    return out


class HttpClient:
    """同步 HTTP 客户端，单任务单实例。"""

    def __init__(
        self,
        scope: ScopeLimits,
        session_headers: Optional[Dict[str, str]] = None,
        rate_per_second: float = 2.0,
        connect_timeout: float = 5.0,
        read_timeout: float = 10.0,
        request_budget: int = 500,
        max_redirects: int = 3,
        cancel_signal=None,
        proxy: str = "",
        auth: Optional["AuthSession"] = None,
        max_retries: int = 2,
        retry_backoff: float = 0.6,
        block_stateful: bool = True,
        allowed_stateful_prefixes: Optional[Iterable[str]] = None,
        on_session_refresh: Optional[Callable[[Dict[str, str]], None]] = None,
    ) -> None:
        self.scope = scope
        self.session_headers = dict(session_headers or {})
        self.auth = auth
        # 第三道防线：客户端级别拒绝有副作用的探测请求。
        # 前两道（爬虫、引擎）拦不住时，这一层保证不会真的写入目标。
        self.block_stateful = bool(block_stateful)
        self.allowed_stateful_prefixes = normalize_prefixes(allowed_stateful_prefixes)
        self.blocked_stateful: List[str] = []
        self.on_session_refresh = on_session_refresh
        self._session_override: Optional[Dict[str, str]] = None
        self.rate_limiter = RateLimiter(rate_per_second)
        self.base_interval = self.rate_limiter.interval
        self.timeout = httpx.Timeout(connect=connect_timeout, read=read_timeout,
                                     write=read_timeout, pool=connect_timeout)
        self.request_budget = int(request_budget)
        self.max_redirects = max_redirects
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff = max(0.0, float(retry_backoff))
        self.cancel_signal = cancel_signal
        self.proxy = proxy or ""
        self.request_count = 0
        self.blocked_count = 0
        self.retry_count = 0
        self.throttled_count = 0
        self.session_refreshes = 0
        self.expired_points: List[str] = []
        self._lock = threading.Lock()
        # trust_env=False 很重要：httpx 默认会读取操作系统代理设置，
        # 若系统代理把 https 配成本地明文端口（常见于 Clash/V2Ray 的 "https://127.0.0.1:port"），
        # 每一条 HTTPS 请求都会在 TLS 握手阶段失败（EOF in violation of protocol）。
        # 扫描器只应使用显式配置的代理。
        self._client = httpx.Client(
            timeout=self.timeout,
            verify=scope.verify_tls,
            follow_redirects=False,
            trust_env=False,
            proxy=self.proxy or None,
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
            headers={"User-Agent": "VulnScanLab/0.1 (authorized-research)"},
        )

    # -- 生命周期 --------------------------------------------------------
    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- 预算与取消 ------------------------------------------------------
    def _check_budget(self) -> None:
        if self.request_count >= self.request_budget:
            raise BudgetExhausted(f"request budget {self.request_budget} exhausted")

    def cancelled(self) -> bool:
        if self.cancel_signal is None:
            return False
        try:
            return bool(self.cancel_signal())
        except Exception:
            return False

    def remaining_budget(self) -> int:
        return max(0, self.request_budget - self.request_count)

    # -- 会话 ------------------------------------------------------------
    def session_header_snapshot(self) -> Dict[str, str]:
        """当前生效的会话头（手工配置 + 自动登录结果）。"""
        auto = self.auth.headers() if self.auth and self.auth.enabled else {}
        return merge_session_headers(self.session_headers, auto)

    def refresh_session(self) -> bool:
        """会话失效时重建认证流程；返回是否成功。"""
        if not (self.auth and self.auth.enabled):
            return False
        try:
            self.auth.refresh()
        except Exception:
            return False
        self.session_refreshes += 1
        if self.on_session_refresh is not None:
            try:
                self.on_session_refresh(self.session_header_snapshot())
            except Exception:
                pass
        return True

    def _throttle(self) -> None:
        """遇到 429/503 时临时降低速率（指数退避），之后逐步恢复。"""
        current = self.rate_limiter.interval
        new_interval = min(max(current * 2, 1.0), 8.0) if current else 1.0
        self.rate_limiter.interval = new_interval
        self.throttled_count += 1

    def _relax(self) -> None:
        if self.base_interval and self.rate_limiter.interval > self.base_interval:
            self.rate_limiter.interval = max(self.base_interval, self.rate_limiter.interval * 0.75)

    # -- 核心请求 --------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        content: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        files: Optional[Dict[str, Any]] = None,
        allow_redirect: bool = True,
    ) -> HTTPResponse:
        """发送请求，内部处理范围校验、副作用拦截、限速、预算、手动重定向、重试与会话刷新。"""
        if self.cancelled():
            raise TaskCancelled("task cancelled")

        # 凭据/权限类端点：即使 block_stateful=False（允许写操作）也要拦，
        # 除非该路径在 allowed_stateful_prefixes 中显式放行。
        if is_hard_denied(url) and not is_allowlisted(url, self.allowed_stateful_prefixes):
            self.blocked_stateful.append(f"{method.upper()} {url}: hard-denied credential endpoint")
            raise StateChangingBlocked(
                f"{method.upper()} {url} blocked: 凭据/权限类端点默认禁止探测，"
                f"如确需测试请在 allowed_stateful_paths 显式放行")

        if self.block_stateful:
            field_names = list((data or {}).keys()) if isinstance(data, dict) else []
            if isinstance(params, dict):
                field_names.extend(params.keys())
            allowed, reason = classify(method, url, field_names,
                                       self.allowed_stateful_prefixes)
            if not allowed:
                self.blocked_stateful.append(f"{method.upper()} {url}: {reason}")
                raise StateChangingBlocked(f"{method.upper()} {url} blocked: {reason}")

        current_url = url
        hops = 0
        started = time.monotonic()
        attempt = 0
        # 用指定会话（越权比对/匿名探测）时不触发主会话刷新
        session_refreshed = self._session_override is not None

        while True:
            if not self.scope.allows(current_url):
                self.blocked_count += 1
                raise ScopeViolation(f"url out of scope: {current_url}")
            self._check_budget()
            self.rate_limiter.wait()
            if self.cancelled():
                raise TaskCancelled("task cancelled")

            base_headers = (self._session_override
                            if self._session_override is not None
                            else self.session_header_snapshot())
            merged_headers = merge_session_headers(base_headers, headers or {})

            with self._lock:
                self.request_count += 1

            try:
                resp = self._client.request(
                    method.upper(),
                    current_url,
                    params=params if hops == 0 else None,
                    data=data if hops == 0 else None,
                    content=content if hops == 0 else None,
                    files=files if hops == 0 else None,
                    headers=merged_headers,
                )
            except TRANSIENT_ERRORS as exc:
                # 瞬时网络/协议错误：有限次重试，不影响其它输入点
                if attempt < self.max_retries:
                    attempt += 1
                    self.retry_count += 1
                    self._backoff(attempt)
                    if self.cancelled():
                        raise TaskCancelled("task cancelled")
                    continue
                return HTTPResponse(
                    status_code=0, headers={}, text="", elapsed_ms=(time.monotonic() - started) * 1000,
                    url=current_url,
                    error=f"{type(exc).__name__}: {exc} (retries={self.max_retries})",
                )
            except httpx.HTTPError as exc:
                return HTTPResponse(
                    status_code=0, headers={}, text="", elapsed_ms=(time.monotonic() - started) * 1000,
                    url=current_url, error=f"{type(exc).__name__}: {exc}",
                )

            # 限流：退避后重试
            if resp.status_code in RATE_LIMIT_STATUSES:
                self._throttle()
                if attempt < self.max_retries:
                    attempt += 1
                    self.retry_count += 1
                    self._backoff(attempt, extra=self.rate_limiter.interval)
                    continue
                return self._to_response(resp, current_url, started)

            self._relax()

            # 会话失效：重定向到登录页 / 401
            location = resp.headers.get("location", "")
            if (
                self.auth
                and self.auth.enabled
                and not session_refreshed
                and detect_session_expiry(current_url, resp.status_code, location, self.auth.config)
            ):
                session_refreshed = True
                if self.refresh_session():
                    attempt = 0
                    hops = 0
                    continue
                raise SessionExpired(f"session expired at {current_url} (login redirect: {location})")

            if allow_redirect and resp.status_code in REDIRECT_STATUSES and hops < self.max_redirects:
                if location:
                    from urllib.parse import urljoin
                    next_url = urljoin(current_url, location)
                    if self.scope.allows(next_url):
                        current_url = next_url
                        hops += 1
                        # 3xx 一般为 GET 语义转换
                        if resp.status_code == 303 or (resp.status_code in (301, 302) and method.upper() == "POST"):
                            method = "GET"
                            data = None
                            content = None
                            files = None
                        attempt = 0
                        continue
                    # 重定向出范围：返回 3xx 本身，不跟随
            break

        return self._to_response(resp, current_url, started)

    def _backoff(self, attempt: int, extra: float = 0.0) -> None:
        delay = self.retry_backoff * (2 ** (attempt - 1)) + extra
        if delay > 0:
            time.sleep(min(delay, 8.0))

    @staticmethod
    def _to_response(resp: httpx.Response, url: str, started: float) -> HTTPResponse:
        body_text = resp.text if resp.content else ""
        return HTTPResponse(
            status_code=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            text=body_text,
            elapsed_ms=(time.monotonic() - started) * 1000,
            url=url,
            content_type=resp.headers.get("content-type", ""),
        )

    def request_as(self, session_headers: Optional[Dict[str, str]], method: str, url: str,
                   **kwargs: Any) -> HTTPResponse:
        """以指定会话头发送请求（不合并主会话）。

        session_headers 为 None 表示匿名；空 dict 也表示不带 Cookie。
        仅用于只读的越权比对。
        """
        previous = self._session_override
        self._session_override = dict(session_headers or {})
        try:
            return self.request(method, url, **kwargs)
        finally:
            self._session_override = previous

    # -- 便捷方法 --------------------------------------------------------
    def replay(self, template: RequestTemplate, *, overrides: Optional[Dict[str, Any]] = None,
               allow_redirect: bool = True) -> HTTPResponse:
        """按模板重放请求；overrides 可替换 query/data/json/headers/body。

        未指定 overrides 时按模板参数还原原始请求（基线采集依赖此行为）。
        """
        overrides = overrides or {}
        method = overrides.get("method", template.method)
        url = overrides.get("url", template.url)
        params = overrides.get("params")
        data = overrides.get("data")
        content = overrides.get("content")
        headers = dict(template.headers)
        headers.update(overrides.get("headers") or {})

        if params is None and data is None and content is None:
            if template.method.upper() == "GET":
                params = {
                    p.name: p.original_value
                    for p in template.parameters
                    if p.location.value in ("query", "form")
                } or None
            elif template.body:
                # 原样提交模板 body
                if template.content_type:
                    headers.setdefault("Content-Type", template.content_type)
                content = template.body.encode("utf-8")
            else:
                data = {
                    p.name: p.original_value
                    for p in template.parameters
                    if p.location.value == "form"
                } or None
        elif params is not None and template.method.upper() == "GET":
            # 补齐未变异的其他 query 参数，保持“只变异一个输入点”
            base_params = {
                p.name: p.original_value
                for p in template.parameters
                if p.location.value in ("query", "form")
            }
            base_params.update(params)
            params = base_params

        return self.request(method, url, params=params, data=data, content=content,
                            headers=headers, allow_redirect=allow_redirect)

    def summarize(self, template: RequestTemplate, overrides: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        overrides = overrides or {}
        summary = {
            "method": overrides.get("method", template.method),
            "url": overrides.get("url", template.url),
            "headers": redact_headers({**template.headers, **(overrides.get("headers") or {})}),
        }
        for key in ("params", "data"):
            if overrides.get(key) is not None:
                summary[key] = {k: _truncate_value(v) for k, v in overrides[key].items()}
        if template.body and not overrides.get("data") and not overrides.get("content"):
            summary["body"] = _truncate_value(template.body)
        return summary


def _truncate_value(value: Any, limit: int = 200) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…"


def iter_scope_urls(urls: Iterable[str], scope: ScopeLimits) -> List[str]:
    return [u for u in urls if scope.allows(u)]
