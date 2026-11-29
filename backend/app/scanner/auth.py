"""认证流程：自动发现登录表单 → 建立并刷新会话。

设计目标是**目标无关**：使用者只提供用户名/密码（以及可选的额外字段，如邀请码），
扫描器自己走到登录页、识别表单字段、依次提交，直到进入业务页面。

配置（任务 limits.login）两种形态：
1) 自动发现（推荐）
   {"auto_discover": true, "username": "admin", "password": "xxx",
    "extra_fields": {"invite_code": "yyy"}}
2) 显式步骤（自动发现失败时兜底）
   {"steps": [{"type": "form", "path": "/login", "fields": {...}}],
    "login_paths": ["/login"], "failure_markers": ["密码错误"]}

认证信息只在执行期使用，写入证据/日志前统一脱敏。
"""
from __future__ import annotations

import copy
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import httpx

DEFAULT_LOGIN_PATHS = ["/login", "/signin", "/sign-in", "/auth/login", "/gate", "/sso",
                       "/passport/login", "/account/login", "/user/login"]
SESSION_COOKIE_HINTS = ("session", "sessid", "jsessionid", "phpsessid", "sid", "token", "auth")

USERNAME_HINTS = ("user", "name", "account", "login", "email", "mobile", "phone", "uid")
PASSWORD_HINTS = ("pass", "pwd", "secret")

# 通用登录失败特征（中英文常见写法）。命中即判定凭据无效，不再往下猜。
# 显式配置的 failure_markers 会追加到这份列表，而不是替换它。
DEFAULT_FAILURE_MARKERS = [
    "用户名或密码错误", "账号或密码错误", "密码错误", "登录失败", "认证失败",
    "invalid credentials", "incorrect password", "wrong password", "login failed",
    "authentication failed", "invalid username or password",
]

# 自动发现时尝试的表单层数上限与页面浏览上限
MAX_AUTO_STEPS = 4
MAX_DISCOVERY_PAGES = 12


class AuthError(Exception):
    """认证流程失败（凭据错误、门禁未通过、网络异常）。"""


@dataclass
class AuthStep:
    type: str = "form"                       # form | get | header
    path: str = ""
    method: str = "POST"
    fields: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "AuthStep":
        step_type = str(raw.get("type") or ("form" if raw.get("fields") else "get")).lower()
        method = str(raw.get("method") or ("POST" if step_type == "form" else "GET")).upper()
        fields = {str(k): str(v) for k, v in (raw.get("fields") or {}).items()}
        headers = {str(k): str(v) for k, v in (raw.get("headers") or {}).items()}
        return cls(type=step_type, path=str(raw.get("path") or ""), method=method,
                   fields=fields, headers=headers)


@dataclass
class AuthConfig:
    steps: List[AuthStep] = field(default_factory=list)
    login_paths: List[str] = field(default_factory=list)
    failure_markers: List[str] = field(default_factory=list)
    # 不进入 Cookie 头的响应头（如 Authorization 由服务端下发）
    capture_headers: List[str] = field(default_factory=list)
    # 自动发现：不写死任何站点路径，扫描器自己找登录表单
    auto_discover: bool = False
    username: str = ""
    password: str = ""
    extra_fields: Dict[str, str] = field(default_factory=dict)
    # 业务页探测：登录成功后用这些路径验证是否真的拿到会话（按顺序尝试）
    verify_paths: List[str] = field(default_factory=list)

    @property
    def enabled(self) -> bool:
        return bool(self.steps) or self.auto_discover

    @classmethod
    def from_dict(cls, raw: Optional[Dict[str, Any]]) -> "AuthConfig":
        if not raw:
            return cls()
        steps = [AuthStep.from_dict(s) for s in (raw.get("steps") or []) if isinstance(s, dict)]
        login_paths = [str(p) for p in (raw.get("login_paths") or [])]
        markers = [str(m) for m in (raw.get("failure_markers") or [])]
        capture = [str(h).lower() for h in (raw.get("capture_headers") or [])]
        auto = bool(raw.get("auto_discover"))
        username = str(raw.get("username") or "")
        password = str(raw.get("password") or "")
        extra = {str(k): str(v) for k, v in (raw.get("extra_fields") or {}).items()}
        verify = [str(p) for p in (raw.get("verify_paths") or [])]
        # 给了用户名密码就默认启用自动发现（除非显式关掉）
        if username and password and not steps and raw.get("auto_discover") is None:
            auto = True
        return cls(steps=steps, login_paths=login_paths, failure_markers=markers,
                   capture_headers=capture, auto_discover=auto,
                   username=username, password=password, extra_fields=extra,
                   verify_paths=verify)

    def is_login_url(self, url: str) -> bool:
        try:
            path = (urlsplit(url).path or "/").lower().rstrip("/")
        except ValueError:
            return False
        if self.login_paths:
            if any(path.endswith(p.lower().rstrip("/")) for p in self.login_paths):
                return True
        # 未显式配置时，用通用登录路径特征兜底
        return any(path.endswith(p) for p in DEFAULT_LOGIN_PATHS)


def redact_auth_config(raw: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """用于对外展示时隐藏密码字段。"""
    if not raw:
        return raw
    safe = copy.deepcopy(raw)
    for key in list(safe.keys()):
        if key in ("password",):
            safe[key] = "***redacted***"
    for step in safe.get("steps") or []:
        fields = step.get("fields") or {}
        for key in list(fields.keys()):
            if any(h in key.lower() for h in ("pass", "secret", "token", "code", "key")):
                fields[key] = "***redacted***"
        headers = step.get("headers") or {}
        for key in list(headers.keys()):
            if key.lower() in ("authorization", "cookie", "x-api-key"):
                headers[key] = "***redacted***"
    extra = safe.get("extra_fields") or {}
    for key in list(extra.keys()):
        if any(h in key.lower() for h in ("pass", "secret", "token", "code", "key")):
            extra[key] = "***redacted***"
    return safe


class AuthSession:
    """维护一个可重建的认证会话。线程安全（浏览器与 HTTP 客户端可能并发检查）。"""

    def __init__(self, config: AuthConfig, base_url: str, verify_tls: bool = True,
                 proxy: str = "", timeout: float = 20.0) -> None:
        self.config = config
        self.base_url = base_url.rstrip("/")
        self.verify_tls = verify_tls
        self.proxy = proxy
        self.timeout = timeout
        self._lock = threading.Lock()
        self._client: Optional[httpx.Client] = None
        self._header_cache: Dict[str, str] = {}
        self.establish_count = 0
        self.last_error = ""
        self.discovery: List[Dict[str, Any]] = []
        self._probed_conventions = False

    # -- 对外 ------------------------------------------------------------
    @property
    def enabled(self) -> bool:
        return self.config.enabled

    def headers(self) -> Dict[str, str]:
        """生成会话请求头；未登录时返回空。"""
        out: Dict[str, str] = {}
        cookie = self.cookie_header()
        if cookie:
            out["Cookie"] = cookie
        for key, value in self._header_cache.items():
            out[key] = value
        return out

    def cookie_header(self) -> str:
        client = self._client
        if client is None:
            return ""
        pairs = []
        for name, value in client.cookies.items():
            pairs.append(f"{name}={value}")
        return "; ".join(pairs)

    def establish(self, force: bool = False) -> Dict[str, str]:
        """建立会话，返回会话头。失败抛 AuthError。"""
        if not self.config.enabled:
            return {}
        with self._lock:
            if self._client is not None and not force:
                return self.headers()
            self._client = None
            self._header_cache = {}
            client = httpx.Client(verify=self.verify_tls, timeout=self.timeout,
                                  follow_redirects=False, trust_env=False,
                                  proxy=self.proxy or None,
                                  headers={"User-Agent": "VulnScanLab/0.1 (authorized-research)"})
            try:
                if self.config.auto_discover:
                    self.discovery = self._auto_discover(client)
                for step in self.config.steps:
                    self._run_step(client, step)
            except AuthError as exc:
                client.close()
                self.last_error = str(exc)
                raise
            except httpx.HTTPError as exc:
                client.close()
                self.last_error = f"{type(exc).__name__}: {exc}"
                raise AuthError(self.last_error) from exc
            self._client = client
            self.establish_count += 1
            return self.headers()

    # -- 自动发现 --------------------------------------------------------
    def _failure_markers(self) -> List[str]:
        """显式配置 + 通用特征；配置只做追加，避免漏配导致“错误页面被当成功”。"""
        markers = list(self.config.failure_markers)
        for m in DEFAULT_FAILURE_MARKERS:
            if m not in markers:
                markers.append(m)
        return markers

    def _auto_discover(self, client: httpx.Client) -> List[Dict[str, Any]]:
        """不依赖站点配置，自己找到登录表单并提交。

        策略（目标无关）：
        1. 访问入口页并跟随重定向；
        2. 若入口页没有表单，则广度有限地跟随同源链接，寻找“带密码框的页面”
           或“URL 像登录页的页面”（很多站点的首页是公开的，登录页只在受保护页面出现）；
        3. 含密码框的表单 → 按字段名语义填用户名/密码 → 提交 → 验证确实进入业务页；
        4. 不含密码框的表单（邀请码门禁/条款确认）→ 用 extra_fields 填 → 提交 → 继续找；
        5. 全站都找不到登录表单 → 返回空列表，表示“无需登录”，不阻塞扫描。
        """
        from bs4 import BeautifulSoup

        steps: List[Dict[str, Any]] = []
        seen: set = set()
        pending: List[str] = [self.base_url + "/"]
        self._probed_conventions = False

        for _ in range(MAX_DISCOVERY_PAGES):
            if not pending:
                break
            url = pending.pop(0)
            if url in seen:
                continue
            seen.add(url)
            respa = self._get_following_redirects(client, url)
            if respa is None:
                continue
            resp = respa
            page_url = str(resp.url)
            # 注意：不能用 page_url 去重再 continue ——
            # 门禁通过后重访入口，最终落点可能与首次相同（都是 /gate），
            # 但此时页面内容已经变成登录页，必须继续解析。
            seen.add(page_url)

            soup = BeautifulSoup(resp.text or "", "html.parser")
            form = self._pick_login_form(soup, page_url)
            if form is None:
                # 本页无表单：把同源链接加入待访问队列（限制数量，避免爬遍全站）
                for link in self._same_origin_links(soup, page_url, limit=8):
                    if link not in seen:
                        pending.append(link)
                # 再补一批“约定俗成的登录路径”作为兜底（与具体站点无关）
                if not self._probed_conventions:
                    self._probed_conventions = True
                    for path in DEFAULT_LOGIN_PATHS:
                        candidate = urljoin(self.base_url + "/", path.lstrip("/"))
                        if candidate not in seen:
                            pending.append(candidate)
                continue

            fields, matched_password = self._fill_fields(form["values"])

            if matched_password:
                submitted = self._submit(client, form["method"], form["action"], fields)
                steps.append({"type": "form", "path": urlsplit(form["action"]).path,
                              "fields": fields, "kind": "login"})
                # 提交响应本身就要检查：很多站点把错误页直接返回 200
                body = submitted.text or ""
                for marker in self._failure_markers():
                    if marker and marker in body:
                        raise AuthError(f"登录失败：命中失败标志 {marker!r}")
                # 3xx 且跳离登录页 = 成功；200 且仍是登录表单 = 失败
                redirected_away = (
                    submitted.status_code in (301, 302, 303, 307, 308)
                    and not self.config.is_login_url(
                        urljoin(str(submitted.url), submitted.headers.get("location", ""))
                    )
                )
                if not redirected_away and self._looks_like_login_page(submitted, str(submitted.url)):
                    raise AuthError("登录失败：提交后仍返回登录表单（凭据可能无效）")
                self._verify_login_success(client)
                return steps

            # 无密码框的表单：只有能填上额外字段时才当门禁处理
            if not fields or not self.config.extra_fields:
                continue
            self._submit(client, form["method"], form["action"], fields)
            steps.append({"type": "form", "path": urlsplit(form["action"]).path,
                          "fields": fields, "kind": "gate"})
            # 门禁通过后必须重新从入口页开始：此时入口的落点通常已从门禁页变成登录页。
            # 不能依赖 seen 判断——入口 URL 一定已经访问过，必须显式重新排队。
            seen.discard(self.base_url + "/")
            pending.insert(0, self.base_url + "/")

        if steps:
            # 只过了门禁没找到登录表单：不算成功
            raise AuthError("自动发现未能定位登录表单（只发现门禁表单）；请补充 login.steps")
        # 全站没有登录表单：按“无需登录”处理
        return []

    def _same_origin_links(self, soup, page_url: str, limit: int = 8) -> List[str]:
        out: List[str] = []
        base_host = urlsplit(self.base_url).netloc
        for node in soup.find_all("a"):
            href = (node.get("href") or "").strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                continue
            absolute = urljoin(page_url, href)
            parsed = urlsplit(absolute)
            if parsed.netloc and parsed.netloc != base_host:
                continue
            absolute = absolute.split("#")[0]
            if absolute not in out:
                out.append(absolute)
            if len(out) >= limit:
                break
        return out

    def _get_following_redirects(self, client: httpx.Client,
                                 url: str, max_hops: int = 5):
        for _ in range(max_hops):
            try:
                resp = client.get(url)
            except httpx.HTTPError:
                return None
            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location", "")
                if not location:
                    return resp
                url = urljoin(url, location)
                continue
            return resp
        return None

    def _next_hop(self, client: httpx.Client, page_url: str):
        """门禁提交后，从重定向目标或页面链接里找下一跳。"""
        # 常见：提交后返回业务首页（此时通常 302 到 / 或 /dashboard）
        for candidate in ("/",):
            url = urljoin(page_url, candidate)
            resp = self._get_following_redirects(client, url)
            if resp is not None:
                return str(resp.url)
        return None

    def _pick_login_form(self, soup, page_url: str):
        """选择最像登录的表单：优先含密码字段，其次字段最多的。"""
        best = None
        best_score = -1
        for form in soup.find_all("form"):
            values: Dict[str, str] = {}
            has_password = False
            for inp in form.find_all(["input", "textarea"]):
                name = (inp.get("name") or "").strip()
                if not name:
                    continue
                input_type = (inp.get("type") or "text").lower()
                if input_type in ("submit", "button", "reset", "image", "checkbox", "radio", "file"):
                    continue
                if input_type == "password":
                    has_password = True
                values[name] = inp.get("value") or ""
            if not values:
                continue
            score = (100 if has_password else 0) + len(values)
            if score > best_score:
                best_score = score
                action_attr = form.get("action") or ""
                action = urljoin(page_url, action_attr) if action_attr else page_url
                method = (form.get("method") or "POST").upper()
                best = {"action": action, "method": method, "values": values,
                        "has_password": has_password}
        return best

    def _fill_fields(self, values: Dict[str, str]) -> Tuple[Dict[str, str], bool]:
        """按字段名语义填值；未识别的字段用 extra_fields 或原值。"""
        fields: Dict[str, str] = {}
        matched_password = False
        username_key = None
        password_key = None
        for name in values:
            lowered = name.lower()
            if password_key is None and any(h in lowered for h in PASSWORD_HINTS):
                password_key = name
            elif username_key is None and any(h in lowered for h in USERNAME_HINTS):
                username_key = name

        for name, original in values.items():
            if name == password_key:
                fields[name] = self.config.password
                matched_password = True
                continue
            if name == username_key:
                fields[name] = self.config.username
                continue
            # 其余字段：优先 extra_fields，其次保留页面原值（hidden token 等）
            matched_extra = None
            for extra_key, extra_value in self.config.extra_fields.items():
                if extra_key.lower() == name.lower():
                    matched_extra = extra_value
                    break
            fields[name] = matched_extra if matched_extra is not None else original

        return fields, matched_password

    def _submit(self, client: httpx.Client, method: str, action: str,
                fields: Dict[str, str]) -> httpx.Response:
        try:
            if method == "GET":
                return client.get(action, params=fields)
            return client.post(action, data=fields)
        except httpx.HTTPError as exc:
            raise AuthError(f"提交登录表单失败: {type(exc).__name__}: {exc}") from exc

    def _looks_like_login_page(self, resp: httpx.Response, url: str) -> bool:
        """页面是否仍是一个登录页（有密码框或 URL 落在登录路径）。"""
        body = (resp.text or "").lower()
        has_password = 'type="password"' in body or "type='password'" in body
        return has_password or self.config.is_login_url(url)

    def _verify_login_success(self, client: httpx.Client) -> None:
        """登录后确认真的进入业务页，避免把“登录页刷回自己”当成成功。

        判定标准：访问候选页后最终落点不再是登录 URL，且页面里没有密码输入框。
        """
        candidates = list(self.config.verify_paths) or ["/"]
        last_seen = ""
        for path in candidates:
            url = urljoin(self.base_url + "/", path.lstrip("/"))
            resp = self._get_following_redirects(client, url)
            if resp is None:
                continue
            last_seen = str(resp.url)
            body = (resp.text or "").lower()
            if any(m and m in (resp.text or "") for m in self._failure_markers()):
                raise AuthError(f"登录失败：命中失败标志（{last_seen}）")
            landed_on_login = self.config.is_login_url(last_seen)
            has_password_input = 'type="password"' in body or "type='password'" in body
            if not landed_on_login and not has_password_input:
                return
        raise AuthError(f"登录后仍停留在登录页（{last_seen or '无响应'}），凭据可能无效")

    def refresh(self) -> Dict[str, str]:
        return self.establish(force=True)

    def close(self) -> None:
        with self._lock:
            if self._client is not None:
                try:
                    self._client.close()
                except Exception:
                    pass
                self._client = None

    # -- 内部 ------------------------------------------------------------
    def _url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return self.base_url + "/" + path.lstrip("/")

    def _run_step(self, client: httpx.Client, step: AuthStep) -> None:
        url = self._url(step.path)
        if step.type == "header":
            self._header_cache.update(step.headers)
            return
        try:
            if step.method == "GET":
                resp = client.get(url, headers=step.headers or None)
            else:
                resp = client.post(url, data=step.fields or None, headers=step.headers or None)
        except httpx.HTTPError as exc:
            raise AuthError(f"step {step.path}: {type(exc).__name__}: {exc}") from exc

        body = resp.text or ""
        for marker in self._failure_markers():
            if marker and marker in body:
                raise AuthError(f"step {step.path}: 命中失败标志 {marker!r}")

        for header_name in self.config.capture_headers:
            value = resp.headers.get(header_name)
            if value:
                display = header_name.title()
                if display.lower() == "authorization":
                    self._header_cache["Authorization"] = value
                else:
                    self._header_cache[display] = value

        if resp.status_code >= 400:
            raise AuthError(f"step {step.path}: HTTP {resp.status_code}")

        # 表单步骤若返回 302 且 Location 仍指向登录页，说明凭据被拒
        location = resp.headers.get("location", "")
        if location and self.config.is_login_url(location) and step.type == "form":
            raise AuthError(f"step {step.path}: 被重定向回登录页 {location}")

    def looks_authenticated(self, client_cookies: Dict[str, str]) -> bool:
        """粗略判断当前 Cookie 是否包含会话凭据。"""
        names = " ".join(client_cookies.keys()).lower()
        return any(hint in names for hint in SESSION_COOKIE_HINTS)


def merge_session_headers(base: Dict[str, str], extra: Dict[str, str]) -> Dict[str, str]:
    """合并手工配置的会话头与自动登录结果；自动登录优先（更新）。"""
    merged = dict(base or {})
    for key, value in (extra or {}).items():
        if not value:
            continue
        for existing in list(merged.keys()):
            if existing.lower() == key.lower():
                merged.pop(existing, None)
        merged[key] = value
    return merged


def detect_session_expiry(response_url: str, response_status: int,
                          location: str, config: AuthConfig) -> bool:
    """响应是否表明会话已失效。"""
    if response_status in (401, 403):
        return True
    if response_status in (301, 302, 303, 307, 308) and location:
        return config.is_login_url(location) or config.is_login_url(response_url)
    return False


def extract_login_form(html: str) -> Tuple[str, Dict[str, str]]:
    """从登录页提取表单 action 与隐藏字段（用于自动填充配置）。"""
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html or "", "html.parser")
    form = soup.find("form")
    if form is None:
        return "", {}
    action = form.get("action") or ""
    fields: Dict[str, str] = {}
    for inp in form.find_all("input"):
        name = (inp.get("name") or "").strip()
        if not name:
            continue
        input_type = (inp.get("type") or "text").lower()
        if input_type in ("hidden", "text", "password"):
            fields[name] = inp.get("value") or ""
    return action, fields