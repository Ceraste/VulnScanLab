"""页面与表单采集：发现允许范围内的链接与表单，抽取可测试参数。

目标无关：不依赖任何站点特定的路径清单，完全由页面内容驱动。
不渲染 JavaScript（SPA 另用浏览器渲染模式，见 crawl(render=True)）。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .http_client import ScopeLimits
from .models import ParamLocation, ParameterRef, RequestTemplate
from .safety import classify, is_allowlisted, is_hard_denied

SKIP_EXT_RE = re.compile(
    r"\.(png|jpe?g|gif|svg|ico|css|js|woff2?|ttf|eot|map|mp4|mp3|webp|pdf|zip|gz|tar|apk|exe|"
    r"docx?|xlsx?|pptx?|rar|7z|iso|dmg)$",
    re.IGNORECASE,
)
DYNAMIC_PARAM_HINT = re.compile(r"(token|csrf|nonce|_token|authenticity)", re.IGNORECASE)
# 明显危险的动作路径：默认不采集为输入点（避免对写操作做注入探测）
UNSAFE_PATH_RE = re.compile(
    r"/(delete|remove|destroy|drop|logout|signout|exit|kill|reset|purge)(/|$|\?|\.)",
    re.IGNORECASE,
)


@dataclass
class CrawlResult:
    pages: List[str] = field(default_factory=list)
    templates: List[RequestTemplate] = field(default_factory=list)
    skipped_out_of_scope: int = 0
    skipped_login: List[str] = field(default_factory=list)
    skipped_unsafe: List[str] = field(default_factory=list)
    skipped_stateful: List[str] = field(default_factory=list)
    failures: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.pages)


def extract_links(base_url: str, html: str, scope: ScopeLimits) -> List[str]:
    soup = BeautifulSoup(html or "", "html.parser")
    links: List[str] = []
    seen: Set[str] = set()
    for tag, attr in (("a", "href"), ("area", "href"), ("iframe", "src"), ("frame", "src")):
        for node in soup.find_all(tag):
            href = (node.get(attr) or "").strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                continue
            absolute = urljoin(base_url, href)
            parsed = urlsplit(absolute)
            cleaned = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))
            if SKIP_EXT_RE.search(parsed.path):
                continue
            if not scope.allows(cleaned):
                continue
            if cleaned not in seen:
                seen.add(cleaned)
                links.append(cleaned)
    return links


def query_template(url: str, source_url: str = "") -> Optional[RequestTemplate]:
    """把带查询参数的 URL 转成可重放模板。"""
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if not pairs:
        return None
    params = [ParameterRef(name=k, location=ParamLocation.QUERY, original_value=v) for k, v in pairs]
    base = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    return RequestTemplate(method="GET", url=base, parameters=params, source_url=source_url or url)


SEED_NUMERIC_NAME_RE = re.compile(
    r"(^id$|_id$|id_|uid|pid|page|pageno|page_no|num|index|offset|limit)", re.IGNORECASE
)
SEED_SKIP_NAMES_RE = re.compile(r"(pass|pwd|secret|token|csrf|nonce|email|phone|mobile|url|file)",
                                re.IGNORECASE)


def _seed_value(name: str, soup) -> str:
    """原值为空时，从页面内容里借一个“看起来有结果”的种子值。

    很多搜索框默认值是空的，基线会因此拿到 0 条业务结果，布尔差异无从比较，
    整个输入点只能判为“无法判断”。这里用页面自身可见文本做种子（或数字 1），
    让基线尽量落在“有结果”的状态。
    """
    if SEED_SKIP_NAMES_RE.search(name or ""):
        return ""
    if SEED_NUMERIC_NAME_RE.search(name or ""):
        return "1"

    # 优先取数据单元格/列表项里的真实业务值（例如员工姓名、工号、商品名），
    # 它们最容易在搜索接口里命中；标题、导航文字往往检索不到结果。
    candidates = []
    for tag in ("td", "li", "p", "dd", "h1", "h2", "h3", "title", "a"):
        for node in soup.find_all(tag, limit=12):
            text = " ".join(node.get_text(" ", strip=True).split())
            if not text:
                continue
            for token in re.split(r"[\s,，。;；:：、/|()（）\[\]<>\"']+", text):
                token = token.strip()
                if 2 <= len(token) <= 20 and not token.isdigit():
                    candidates.append(token)
    return candidates[0] if candidates else ""


def form_templates(base_url: str, html: str, scope: ScopeLimits, *,
                   allow_stateful: bool = False,
                   allowlist: Sequence[str] = (),
                   skipped: Optional[List[str]] = None) -> List[RequestTemplate]:
    """从页面表单生成请求模板。

    默认只保留“幂等、无副作用”的表单（通常是 GET 搜索）。
    写操作表单（新增/删除/改角色/改密码…）会被跳过并记入 skipped，
    避免注入探测产生真实数据变更。需要测某个 POST 查询接口时用 allowlist 放行。
    """
    soup = BeautifulSoup(html or "", "html.parser")
    templates: List[RequestTemplate] = []

    for form in soup.find_all("form"):
        action = (form.get("action") or base_url).strip()
        method = (form.get("method") or "GET").upper()
        if method not in ("GET", "POST"):
            continue
        target_url = urljoin(base_url, action)
        action_parsed = urlsplit(target_url)
        clean_url = urlunsplit((action_parsed.scheme, action_parsed.netloc, action_parsed.path, "", ""))
        if not scope.allows(clean_url):
            continue

        fields: List[ParameterRef] = []
        hidden: Dict[str, str] = {}
        for inp in form.find_all(["input", "textarea", "select"]):
            name = (inp.get("name") or "").strip()
            if not name:
                continue
            input_type = (inp.get("type") or "text").lower()
            if input_type in ("submit", "button", "reset", "file", "image"):
                if input_type == "file":
                    fields.append(ParameterRef(name=name, location=ParamLocation.UPLOAD, original_value=""))
                continue
            if inp.name == "select":
                option = inp.find("option")
                value = (option.get("value") if option else "") or ""
            elif inp.name == "textarea":
                value = inp.text or ""
            else:
                value = inp.get("value") or ""
            if input_type == "hidden":
                hidden[name] = value
            seeded = False
            # 只给 GET 表单补种子值（搜索框）；POST 表单保持原始空值，
            # 否则会把“管理员”这类页面词当成业务数据提交。
            if method == "GET" and value == "" and input_type in ("text", "search", ""):
                seed = _seed_value(name, soup)
                if seed:
                    value = seed
                    seeded = True
            fields.append(ParameterRef(name=name, location=ParamLocation.FORM,
                                       original_value=value, seeded=seeded))

        if not fields:
            continue

        # 凭据/权限类表单：无论是否允许写操作都跳过（除非显式放行）
        if is_hard_denied(clean_url) and not is_allowlisted(clean_url, allowlist):
            if skipped is not None:
                skipped.append(f"{method} {clean_url}: credential endpoint (hard-denied)")
            continue

        # 副作用判定：写操作表单默认不进入探测范围
        field_names = [f.name for f in fields]
        allowed, reason = classify(method, clean_url, field_names, allowlist)
        if not allowed and not allow_stateful:
            if skipped is not None:
                skipped.append(f"{method} {clean_url}: {reason}")
            continue

        if method == "GET":
            # GET 表单字段最终进入查询串，统一标记为 query
            for f in fields:
                if f.location == ParamLocation.FORM:
                    f.location = ParamLocation.QUERY
            templates.append(RequestTemplate(method="GET", url=clean_url, parameters=fields,
                                             source_url=base_url))
        else:
            # 表单默认编码 application/x-www-form-urlencoded
            encoded = urlencode({f.name: f.original_value for f in fields})
            templates.append(
                RequestTemplate(
                    method="POST",
                    url=clean_url,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    body=encoded,
                    content_type="application/x-www-form-urlencoded",
                    parameters=fields,
                    source_url=base_url,
                )
            )
    return templates


_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                      r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_LONG_HEX_RE = re.compile(r"[0-9a-fA-F]{16,}")


def structural_key(url: str) -> str:
    """把 /article/1 与 /article/2、?id=1 与 ?id=2 归并为同一个“结构”。

    用于爬取去重：避免数字型/伪静态列表把 max_pages 预算耗尽。
    """
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url
    segments = []
    for seg in (parsed.path or "/").split("/"):
        if seg.isdigit():
            segments.append(":num")
        elif _UUID_RE.fullmatch(seg):
            segments.append(":uuid")
        elif _LONG_HEX_RE.fullmatch(seg):
            segments.append(":hex")
        else:
            segments.append(seg)
    query_keys = "&".join(sorted(k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)))
    return urlunsplit((parsed.scheme, parsed.netloc, "/".join(segments), query_keys, ""))


def captured_templates(captured: List[dict], page_url: str, scope: ScopeLimits,
                       limit: int = 40) -> List[RequestTemplate]:
    """把浏览器抓到的 XHR/fetch 请求转成请求模板（JSON / 表单 / 无 body）。"""
    import json as _json

    out: List[RequestTemplate] = []
    for item in captured[:limit]:
        url = str(item.get("url") or "")
        if not url or not scope.allows(url):
            continue
        method = str(item.get("method") or "GET").upper()
        raw_headers = {str(k): str(v) for k, v in (item.get("headers") or {}).items()}
        keep = {}
        for key, value in raw_headers.items():
            lowered = key.lower()
            if lowered in ("content-type", "accept", "x-requested-with") or lowered.startswith("x-"):
                keep[key] = value
        body = str(item.get("post_data") or "")
        content_type = keep.get("Content-Type") or keep.get("content-type") or ""
        # 查询串也是输入点：拆成参数并把 URL 归一化（否则重放时参数会重复）
        parsed_url = urlsplit(url)
        query_pairs = parse_qsl(parsed_url.query, keep_blank_values=True)
        if query_pairs:
            url = urlunsplit((parsed_url.scheme, parsed_url.netloc, parsed_url.path, "", ""))
        params: List[ParameterRef] = [
            ParameterRef(name=k, location=ParamLocation.QUERY, original_value=v)
            for k, v in query_pairs
        ]
        if body:
            if "json" in content_type.lower() or body.lstrip().startswith(("{", "[")):
                try:
                    from .mutate import iter_json_scalar_paths
                    data = _json.loads(body)
                    params = [ParameterRef(name=path, location=ParamLocation.JSON,
                                           original_value=str(value))
                              for path, value in iter_json_scalar_paths(data) if path]
                except ValueError:
                    params = []
            else:
                params = [ParameterRef(name=k, location=ParamLocation.FORM, original_value=v)
                          for k, v in parse_qsl(body, keep_blank_values=True)]
        out.append(RequestTemplate(method=method, url=url, headers=keep, body=body,
                                   content_type=content_type, parameters=params,
                                   source_url=page_url))
    return out


def dedupe_templates(templates: List[RequestTemplate]) -> List[RequestTemplate]:
    seen: Set[str] = set()
    out: List[RequestTemplate] = []
    for t in templates:
        key = f"{t.method}|{t.url}|{','.join(sorted(p.key() for p in t.parameters))}"
        if key in seen:
            continue
        seen.add(key)
        out.append(t)
    return out


def crawl(client, start_urls: List[str], scope: ScopeLimits, *, depth: int = 2,
          max_pages: int = 30, cancel_signal=None,
          login_paths: Optional[List[str]] = None,
          browser=None, render: bool = False,
          allow_stateful: bool = False,
          allowlist: Sequence[str] = ()) -> CrawlResult:
    """广度优先采集。返回可测试的请求模板集合。

    - login_paths：配置了自动登录时跳过登录/门禁页面。
    - render=True 且提供 browser：用浏览器渲染后再采集（SPA 站点）。
    - allow_stateful / allowlist：默认只采集无副作用的请求；写操作需显式放行。
    """
    result = CrawlResult()
    queue: List[tuple] = [(u, 0) for u in start_urls if scope.allows(u)]
    visited: Set[str] = set()          # 实际 URL
    visited_struct: Set[str] = set()   # 结构键，避免数字型列表耗尽预算
    login_paths = [p.lower().rstrip("/") for p in (login_paths or [])]

    def _is_login(url: str) -> bool:
        if not login_paths:
            return False
        path = (urlsplit(url).path or "/").lower().rstrip("/")
        return any(path.endswith(p) for p in login_paths)

    while queue and len(visited) < max_pages:
        if cancel_signal and cancel_signal():
            break
        url, current_depth = queue.pop(0)
        if url in visited:
            continue
        visited.add(url)
        key = structural_key(url)
        if key in visited_struct and current_depth > 0:
            continue
        visited_struct.add(key)
        if _is_login(url):
            result.skipped_login.append(url)
            continue
        if UNSAFE_PATH_RE.search(urlsplit(url).path or ""):
            result.skipped_unsafe.append(url)
            continue

        links: List[str] = []
        captured: List[dict] = []
        html = ""
        final_url = url

        if render and browser is not None:
            rendered = browser.crawl_page(url)
            if rendered and len(rendered) == 4:
                final_url, html, links, captured = rendered
            elif rendered:
                final_url, html, links = rendered
                captured = []
        if not html:
            try:
                resp = client.request("GET", url)
            except Exception as exc:  # noqa: BLE001
                result.failures.append(f"{url}: {type(exc).__name__}")
                continue
            if not resp.ok:
                result.failures.append(f"{url}: status={resp.status_code} error={resp.error}")
                continue
            if "html" not in (resp.content_type or "").lower() and \
                    "<html" not in (resp.text or "")[:2000].lower():
                continue
            html = resp.text
            final_url = resp.url or url

        result.pages.append(final_url)
        tpl = query_template(final_url)
        if tpl:
            ok, reason = classify("GET", tpl.url, [p.name for p in tpl.parameters], allowlist)
            if ok or allow_stateful:
                result.templates.append(tpl)
            else:
                result.skipped_stateful.append(f"GET {tpl.url}: {reason}")
        result.templates.extend(form_templates(
            final_url, html, scope,
            allow_stateful=allow_stateful, allowlist=allowlist,
            skipped=result.skipped_stateful,
        ))
        if captured:
            # 浏览器抓到的 XHR/fetch：前后端分离应用的主要输入点来源
            result.templates.extend(captured_templates(captured, final_url, scope))
            result.notes.append(f"{final_url}: 捕获 {len(captured)} 个 XHR/fetch 请求")

        if current_depth < depth:
            candidates = links or extract_links(final_url, html, scope)
            for link in candidates:
                if not scope.allows(link):
                    result.skipped_out_of_scope += 1
                    continue
                if SKIP_EXT_RE.search(urlsplit(link).path):
                    continue
                if _is_login(link):
                    result.skipped_login.append(link)
                    continue
                if UNSAFE_PATH_RE.search(urlsplit(link).path or ""):
                    result.skipped_unsafe.append(link)
                    continue
                if is_hard_denied(link) and not is_allowlisted(link, allowlist):
                    result.skipped_stateful.append(f"GET {link}: credential endpoint (hard-denied)")
                    continue
                # 链接本身也可能带副作用（例如 GET /employee/delete?id=1）
                ok, reason = classify("GET", link, allowlist=allowlist)
                if not ok and not allow_stateful:
                    result.skipped_stateful.append(f"GET {link}: {reason}")
                    continue
                if link in visited:
                    continue
                if structural_key(link) in visited_struct and current_depth + 1 > 0:
                    continue
                if (link, current_depth + 1) not in queue:
                    queue.append((link, current_depth + 1))

    result.templates = dedupe_templates(result.templates)
    return result