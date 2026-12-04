"""浏览器验证：用 Playwright + Chromium 在真实浏览器中确认反射型 XSS 是否执行。

设计要点（md 6.2）：
- 以目标实际返回的页面和响应头执行测试，保留原有 CSP 与安全机制。
- 通过仅记录唯一测试标记的本地绑定回调确认执行（expose_binding）。
- 每个验证使用独立浏览器上下文，验证后关闭。
- 验证脚本只发送本次标记，不读取 Cookie、页面隐私或用户数据。
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .http_client import ScopeLimits

DOM_SINK_HOOK = """
(() => {
  const report = (sink, value) => {
    try {
      const hits = window.__vulnscan_hits || (window.__vulnscan_hits = []);
      hits.push({ sink: String(sink), value: String(value === undefined ? '' : value).slice(0, 500) });
    } catch (e) {}
  };
  try {
    const desc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
    if (desc && desc.set) {
      Object.defineProperty(Element.prototype, 'innerHTML', {
        configurable: true,
        get: desc.get,
        set: function (v) { report('innerHTML', v); return desc.set.call(this, v); },
      });
    }
  } catch (e) {}
  try {
    const origWrite = document.write.bind(document);
    document.write = function (...args) { report('document.write', args.join('')); return origWrite(...args); };
  } catch (e) {}
  try {
    const origEval = window.eval;
    window.eval = function (code) { report('eval', code); return origEval(code); };
  } catch (e) {}
  try {
    const origAssign = location.assign.bind(location);
    location.assign = function (u) { report('location.assign', u); return origAssign(u); };
  } catch (e) {}
  try {
    const origReplace = location.replace.bind(location);
    location.replace = function (u) { report('location.replace', u); return origReplace(u); };
  } catch (e) {}
})();
"""



@dataclass
class BrowserResult:
    executed: bool = False
    tokens: List[str] = field(default_factory=list)
    page_url: str = ""
    frame_url: str = ""
    console: List[str] = field(default_factory=list)
    screenshot_path: str = ""
    error: str = ""
    duration_ms: float = 0.0
    blocked_reason: str = ""

    def summary(self) -> Dict[str, Any]:
        return {
            "executed": self.executed,
            "page_url": self.page_url,
            "frame_url": self.frame_url,
            "duration_ms": round(self.duration_ms, 1),
            "error": self.error,
            "blocked_reason": self.blocked_reason,
            "console": self.console[-10:],
        }


class BrowserUnavailable(Exception):
    pass


class BrowserValidator:
    """任务级浏览器资源管理：懒加载 Chromium，单上下文串行执行。"""

    def __init__(self, scope: ScopeLimits, session_headers: Optional[Dict[str, str]] = None,
                 timeout_ms: int = 15000, screenshot_dir: str = "", proxy: str = "") -> None:
        self.scope = scope
        self.session_headers = dict(session_headers or {})
        self.timeout_ms = int(timeout_ms)
        self.screenshot_dir = screenshot_dir
        self.proxy = proxy or ""
        self._playwright = None
        self._browser = None
        self._lock = threading.Lock()

    # -- 生命周期 --------------------------------------------------------
    def _ensure_browser(self) -> None:
        if self._browser is not None:
            return
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:  # pragma: no cover
            raise BrowserUnavailable(f"playwright not installed: {exc}") from exc
        try:
            self._playwright = sync_playwright().start()
            self._browser = self._playwright.chromium.launch(headless=True)
        except Exception as exc:  # noqa: BLE001
            self.close()
            raise BrowserUnavailable(f"chromium launch failed: {exc}") from exc

    def close(self) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        except Exception:
            pass
        try:
            if self._playwright is not None:
                self._playwright.stop()
        except Exception:
            pass
        self._browser = None
        self._playwright = None

    def __enter__(self) -> "BrowserValidator":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- 认证信息 --------------------------------------------------------
    def _cookies_for(self, url: str) -> List[Dict[str, Any]]:
        """把 Cookie 请求头转换为 Playwright cookie（仅发给目标主机）。"""
        raw = ""
        for key, value in self.session_headers.items():
            if key.lower() == "cookie":
                raw = value
                break
        if not raw:
            return []
        parsed = urlsplit(url)
        cookies = []
        for piece in raw.split(";"):
            if "=" not in piece:
                continue
            name, _, value = piece.partition("=")
            name, value = name.strip(), value.strip()
            if not name:
                continue
            cookie: Dict[str, Any] = {
                "name": name,
                "value": value,
                "domain": parsed.hostname or "127.0.0.1",
                "path": "/",
            }
            if parsed.scheme == "https":
                cookie["secure"] = True
            cookies.append(cookie)
        return cookies

    def refresh_session_headers(self, headers: Optional[Dict[str, str]] = None) -> None:
        """会话被重建后同步浏览器侧会话头。"""
        if headers:
            self.session_headers = dict(headers)

    def _extra_headers(self) -> Dict[str, str]:
        return {
            k: v for k, v in self.session_headers.items()
            if k.lower() not in ("cookie", "host", "content-length", "accept-encoding")
        }

# -- 采集：渲染动态页面 ----------------------------------------------
    def crawl_page(self, url: str) -> Optional[Tuple[str, str, List[str], List[Dict[str, Any]]]]:
        """用浏览器渲染页面，返回 (最终 URL, HTML, 链接列表, 捕获的 XHR/fetch 请求)。

        SPA / 前端路由站点在静态 HTML 里没有链接与表单，需要渲染后再采集；
        同时监听页面发出的 XHR/fetch，拿到前后端分离应用真正的 API 输入点。
        """
        with self._lock:
            if not self.scope.allows(url):
                return None
            try:
                self._ensure_browser()
            except BrowserUnavailable:
                return None
            context = None
            try:
                context = self._browser.new_context(
                    ignore_https_errors=True,
                    extra_http_headers=self._extra_headers(),
                    user_agent="VulnScanLab/0.1 (authorized-research)",
                    proxy={"server": self.proxy} if self.proxy else None,
                )
                cookies = self._cookies_for(url)
                if cookies:
                    context.add_cookies(cookies)

                def _route(route) -> None:
                    try:
                        if self.scope.allows(route.request.url):
                            route.continue_()
                        else:
                            route.abort()
                    except Exception:
                        pass

                context.route("**/*", _route)
                page = context.new_page()
                page.set_default_navigation_timeout(self.timeout_ms)

                captured: List[Dict[str, Any]] = []

                def _on_request(req) -> None:
                    try:
                        if req.resource_type not in ("xhr", "fetch"):
                            return
                        if not self.scope.allows(req.url):
                            return
                        captured.append({
                            "method": req.method,
                            "url": req.url,
                            "headers": dict(req.headers),
                            "post_data": req.post_data or "",
                        })
                    except Exception:
                        pass

                page.on("request", _on_request)
                page.goto(url, wait_until="networkidle")
                page.wait_for_timeout(300)
                html = page.content()
                final_url = page.url
                links = self._collect_rendered_links(page, final_url)
                return final_url, html, links, captured
            except Exception:
                return None
            finally:
                if context is not None:
                    try:
                        context.close()
                    except Exception:
                        pass

    def _collect_rendered_links(self, page, base_url: str) -> List[str]:
        from urllib.parse import urljoin

        try:
            raw = page.evaluate(
                """() => Array.from(document.querySelectorAll('a[href], area[href]'))
                        .map(e => e.getAttribute('href')).filter(Boolean)"""
            )
        except Exception:
            raw = []
        out: List[str] = []
        seen = set()
        for href in raw or []:
            href = (href or "").strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                continue
            absolute = urljoin(base_url, href)
            if absolute not in seen:
                seen.add(absolute)
                out.append(absolute)
        return out


    # -- DOM XSS：Sink Hook ----------------------------------------------
    def verify_dom_sink(self, url: str, token: str) -> Dict[str, Any]:
        """加载页面并 Hook innerHTML/document.write/eval/location，检查标记是否流入 Sink。

        返回 {"hit": bool, "sinks": [...], "page_url": str, "error": str}。
        """
        with self._lock:
            result: Dict[str, Any] = {"hit": False, "sinks": [], "page_url": "", "error": ""}
            if not self.scope.allows(url):
                result["error"] = "scope violation"
                return result
            try:
                self._ensure_browser()
            except BrowserUnavailable as exc:
                result["error"] = str(exc)
                return result

            hits: List[Dict[str, str]] = []
            context = None
            try:
                context = self._browser.new_context(
                    ignore_https_errors=True,
                    extra_http_headers=self._extra_headers(),
                    user_agent="VulnScanLab/0.1 (authorized-research)",
                    proxy={"server": self.proxy} if self.proxy else None,
                )
                cookies = self._cookies_for(url)
                if cookies:
                    context.add_cookies(cookies)
                context.add_init_script(DOM_SINK_HOOK)

                def _route(route) -> None:
                    try:
                        if self.scope.allows(route.request.url):
                            route.continue_()
                        else:
                            route.abort()
                    except Exception:
                        pass

                context.route("**/*", _route)
                page = context.new_page()
                page.set_default_timeout(self.timeout_ms)
                page.goto(url, wait_until="load")
                page.wait_for_timeout(800)
                result["page_url"] = page.url
                try:
                    collected = page.evaluate("() => window.__vulnscan_hits || []")
                    if isinstance(collected, list):
                        hits.extend(h for h in collected if isinstance(h, dict))
                except Exception:
                    pass
            except Exception as exc:  # noqa: BLE001
                result["error"] = f"{type(exc).__name__}: {exc}"
            finally:
                if context is not None:
                    try:
                        context.close()
                    except Exception:
                        pass

            matched = [h for h in hits if token and token in h.get("value", "")]
            result["sinks"] = matched[:5]
            result["hit"] = bool(matched)
            return result

    # -- 验证入口 --------------------------------------------------------
    def verify_get(self, url: str, token: str, click_trigger: bool = False) -> BrowserResult:
        """导航到带 payload 的 URL。

        click_trigger：用于 javascript: 伪协议这类“必须用户交互才执行”的场景。
        只在 URL 上下文里启用，其余场景不点击，避免把页面自带脚本当成证据。
        """
        def action(page, ctx):
            page.goto(url, wait_until="load")
            if not click_trigger:
                return
            # 仅点击 href/src 中包含本次 token 的元素
            script = """
            (token) => {
                const nodes = Array.from(document.querySelectorAll('a[href], iframe[src]'));
                for (const el of nodes) {
                    const target = el.getAttribute('href') || el.getAttribute('src') || '';
                    if (target.includes(token)) {
                        try { el.click(); } catch (e) { return false; }
                        return true;
                    }
                }
                return false;
            }
            """
            try:
                page.evaluate(script, token)
                page.wait_for_timeout(300)
            except Exception:
                pass

        return self._run(action, url, token)

    def verify_form_submit(self, page_url: str, field_name: str, payload: str, token: str,
                           expect_url: str) -> BrowserResult:
        def action(page, ctx):
            page.goto(page_url, wait_until="load")
            script = """
            (args) => {
                const [name, value] = args;
                const el = document.querySelector(`[name="${CSS.escape(name)}"]`);
                if (!el) { return false; }
                el.value = value;
                const form = el.form;
                if (!form) { return false; }
                if (typeof form.requestSubmit === 'function') { form.requestSubmit(); }
                else { form.submit(); }
                return true;
            }
            """
            ok = page.evaluate(script, [field_name, payload])
            if ok:
                try:
                    page.wait_for_load_state("load", timeout=min(5000, self.timeout_ms))
                except Exception:
                    pass
            return ok

        return self._run(action, expect_url, token)

    def _run(self, action, expect_url: str, token: str) -> BrowserResult:
        with self._lock:
            started = time.monotonic()
            result = BrowserResult()
            if not self.scope.allows(expect_url):
                result.error = "scope violation"
                return result
            try:
                self._ensure_browser()
            except BrowserUnavailable as exc:
                result.blocked_reason = str(exc)
                return result

            seen_tokens: List[str] = []
            frame_urls: List[str] = []
            console_lines: List[str] = []

            context = None
            try:
                context = self._browser.new_context(
                    ignore_https_errors=True,
                    extra_http_headers=self._extra_headers(),
                    user_agent="VulnScanLab/0.1 (authorized-research)",
                    proxy={"server": self.proxy} if self.proxy else None,
                )
                cookies = self._cookies_for(expect_url)
                if cookies:
                    context.add_cookies(cookies)

                # Playwright 的 Python 绑定回调签名是 callback(source, *args)：
                # source 是 {browserContext, page, frame}，真正的调用参数在后面。
                def _binding(source, *args) -> None:
                    try:
                        seen_tokens.append(str(args[0]) if args else "")
                        if isinstance(source, dict):
                            frame = source.get("frame")
                            if frame is not None:
                                frame_urls.append(getattr(frame, "url", "") or "")
                    except Exception:
                        pass

                context.expose_binding("__vulnscan_report", _binding)

                page = context.new_page()
                page.set_default_timeout(self.timeout_ms)
                page.set_default_navigation_timeout(self.timeout_ms)
                page.on("console", lambda msg: console_lines.append(f"{msg.type}: {msg.text[:200]}"))
                page.on("dialog", lambda dialog: dialog.dismiss())

                # 阻止离开范围（含重定向）
                def _route(route) -> None:
                    try:
                        if self.scope.allows(route.request.url):
                            route.continue_()
                        else:
                            route.abort()
                    except Exception:
                        pass

                context.route("**/*", _route)

                action(page, context)

                # 等待标记回调（最多 1.5 秒，期间允许异步脚本执行）
                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline and token not in seen_tokens:
                    page.wait_for_timeout(100)

                result.tokens = list(seen_tokens)
                result.executed = token in seen_tokens
                result.page_url = page.url
                result.frame_url = frame_urls[0] if frame_urls else page.url

                if result.executed and self.screenshot_dir:
                    try:
                        import os
                        os.makedirs(self.screenshot_dir, exist_ok=True)
                        path = os.path.join(self.screenshot_dir, f"xss_{token[:16]}.png")
                        page.screenshot(path=path, full_page=False)
                        result.screenshot_path = path
                    except Exception:
                        pass

                if not result.executed:
                    result.blocked_reason = "no binding callback observed"
            except Exception as exc:  # noqa: BLE001
                result.error = f"{type(exc).__name__}: {exc}"
            finally:
                if context is not None:
                    try:
                        context.close()
                    except Exception:
                        pass
                result.console = console_lines
                result.duration_ms = (time.monotonic() - started) * 1000
            return result
