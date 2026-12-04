"""反射型 / 存储型 XSS 检测：定位反射 → 逐点判上下文 → 模板 → 浏览器确认。

判定标准：
- 字符串出现在响应里只是“反射”，不能单独确认 XSS。
- 以“当前页面/框架中的唯一标记回调”作为执行证据。
- 保留原有 CSP 和浏览器安全机制；未执行时记录“反射线索/未确认”及真实原因。

相较初版的改进：
1. 同一参数可能在页面多处反射（文本框属性 + 正文）：逐点判断上下文，任一执行即确认。
2. 新增 textarea / title / application/json 脚本块 / srcdoc / 事件属性 上下文。
3. 事件属性额外尝试 JS 字符串逃逸（单引号/双引号闭合）。
4. 记录具体的输出编码变换（`<`→`&lt;`、引号实体化等），报告可解释。
5. 解析 CSP 指令，说明是被哪条规则拦下的。
6. 无反射但参数名出现在内联脚本里 → 记为“疑似 DOM XSS”线索，不冒充确认。
7. 存储型（`limits.xss_stored=true` + 提交路径在允许列表内）做“提交→回读→浏览器验证”。
"""
from __future__ import annotations

import html
import random
import re
import string
from typing import Any, Dict, List, Optional, Tuple

from ..baseline import find_all
from ..models import (
    Confidence,
    EvidenceRecord,
    FindingRecord,
    FindingStatus,
    ModuleStatus,
    ParamLocation,
    PluginResult,
    ScanContext,
    Severity,
    new_id,
)
from ..mutate import build_overrides
from .base import Plugin, register


def _token(n: int = 10) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _uniq() -> str:
    return new_id()[:8]


# ---------------------------------------------------------------- 上下文
CTX_HTML_TEXT = "html_text"
CTX_ATTR_DQ = "attr_double_quoted"
CTX_ATTR_SQ = "attr_single_quoted"
CTX_ATTR_UNQUOTED = "attr_unquoted"
CTX_EVENT_DQ = "event_handler_double_quoted"
CTX_EVENT_SQ = "event_handler_single_quoted"
CTX_SCRIPT = "script"
CTX_SCRIPT_JSON = "script_json"
CTX_COMMENT = "comment"
CTX_URL_ATTR = "url_attr"
CTX_TEXTAREA = "textarea"
CTX_TITLE = "title"
CTX_SRCDOC = "srcdoc"
CTX_UNKNOWN = "unknown"

SUPPORTED_CONTEXTS = {
    CTX_HTML_TEXT, CTX_ATTR_DQ, CTX_ATTR_SQ, CTX_ATTR_UNQUOTED,
    CTX_EVENT_DQ, CTX_EVENT_SQ, CTX_SCRIPT, CTX_SCRIPT_JSON,
    CTX_COMMENT, CTX_URL_ATTR, CTX_TEXTAREA, CTX_TITLE, CTX_SRCDOC,
}

RAW_TEXT_TAGS = {"textarea": CTX_TEXTAREA, "title": CTX_TITLE}
URL_ATTRS = {"href", "src", "action", "formaction", "data", "poster", "background"}


def _context_at(text: str, index: int) -> str:
    """推断标记所处上下文（按 HTML 解析顺序判断）。"""
    head = text[:index]
    lower = head.lower()

    # 1) 注释内部优先：注释里的 < 不会被解析成标签
    if head.rfind("<!--") > head.rfind("-->"):
        return CTX_COMMENT

    # 2) 原始文本元素：内容不解析标签
    for tag, ctx in RAW_TEXT_TAGS.items():
        if lower.rfind(f"<{tag}") > lower.rfind(f"</{tag}"):
            return ctx

    # 3) 脚本块（含 JSON 数据块）
    last_open = lower.rfind("<script")
    if last_open > lower.rfind("</script"):
        opening = head[last_open:last_open + 300].lower()
        if "application/json" in opening or "application/ld+json" in opening:
            return CTX_SCRIPT_JSON
        return CTX_SCRIPT

    # 4) 标签内部
    last_lt = head.rfind("<")
    if last_lt <= head.rfind(">"):
        return CTX_HTML_TEXT

    tag_text = head[last_lt:]
    quotes = list(re.finditer(r"=\s*([\"'])", tag_text))
    if quotes:
        last = quotes[-1]
        quote = last.group(1)
        if tag_text[last.end():].find(quote) >= 0:
            return CTX_UNKNOWN          # 最近的属性已闭合，标记不在属性值里
        name_match = re.search(r"([\w:-]+)\s*$", tag_text[:last.start()])
        attr = (name_match.group(1).lower() if name_match else "")
        if attr == "srcdoc":
            return CTX_SRCDOC
        if attr.startswith("on"):
            return CTX_EVENT_DQ if quote == '"' else CTX_EVENT_SQ
        if attr in URL_ATTRS:
            return CTX_URL_ATTR
        return CTX_ATTR_DQ if quote == '"' else CTX_ATTR_SQ

    if re.search(r"=\s*$", tag_text) or re.search(r"=\s*[^\s>]+$", tag_text):
        return CTX_ATTR_UNQUOTED
    return CTX_UNKNOWN


def _payloads(context: str, token: str) -> List[str]:
    cb = f"__vulnscan_report('{token}')"
    script = f"<script>{cb}</script>"
    if context == CTX_HTML_TEXT:
        return [script, f"<img src=x onerror=\"{cb}\">", f"<svg onload=\"{cb}\">"]
    if context == CTX_ATTR_DQ:
        return [f"\"><script>{cb}</script>", f"\" onmouseover=\"{cb}\" x=\"",
                f"\"><img src=x onerror=\"{cb}\">"]
    if context == CTX_ATTR_SQ:
        return [f"'><script>{cb}</script>", f"' onmouseover='{cb}' x='",
                f"'><img src=x onerror='{cb}'>"]
    if context == CTX_ATTR_UNQUOTED:
        return [f" onmouseover={cb} x=", f"><script>{cb}</script>"]
    if context in (CTX_EVENT_DQ, CTX_EVENT_SQ):
        # 事件处理器内部：先闭合 JS 字符串，再逃出属性
        return [f"';{cb};//", f"\";{cb};//", f"\"><script>{cb}</script>"]
    if context == CTX_SCRIPT:
        return [f"</script><script>{cb}</script>", f"';{cb};//", f"\"</script><script>{cb}</script>"]
    if context == CTX_SCRIPT_JSON:
        return [f"</script><script>{cb}</script>", f"\";{cb};//"]
    if context == CTX_COMMENT:
        return [f"--><script>{cb}</script>", f"--><img src=x onerror=\"{cb}\">"]
    if context == CTX_URL_ATTR:
        return [f"javascript:{cb}", f"\"><script>{cb}</script>", f"javascript:void({cb})"]
    if context == CTX_TEXTAREA:
        return [f"</textarea><script>{cb}</script>", f"</textarea><img src=x onerror=\"{cb}\">"]
    if context == CTX_TITLE:
        return [f"</title><script>{cb}</script>"]
    if context == CTX_SRCDOC:
        return [f"<script>{cb}</script>", f"\" onload=\"{cb}\" x=\""]
    return []


# ---------------------------------------------------------------- CSP / 编码
def parse_csp(header: str) -> Dict[str, List[str]]:
    directives: Dict[str, List[str]] = {}
    for part in (header or "").split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = tokens[1:]
    return directives


def csp_inline_reason(header: str) -> str:
    """内联脚本是否被 CSP 阻止；返回可读原因，未阻止返回空串。"""
    if not header:
        return ""
    directives = parse_csp(header)
    sources = directives.get("script-src") or directives.get("default-src")
    if not sources:
        return ""
    if "'unsafe-inline'" in sources:
        return ""
    detail = "script-src" if "script-src" in directives else "default-src"
    return f"CSP {detail}={' '.join(sources)} 未包含 'unsafe-inline'"


def detect_encoding(payload: str, text: str) -> List[str]:
    """判断响应里出现了哪些输出编码变换。"""
    found: List[str] = []
    checks = {
        "html_entity:<": ("<", "&lt;"),
        "html_entity:>": (">", "&gt;"),
        "html_entity:\"": ('"', "&quot;"),
        "html_entity:'": ("'", "&#x27;"),
        "html_entity:'#39": ("'", "&#39;"),
    }
    for label, (raw, encoded) in checks.items():
        if raw in payload and encoded in text and payload not in text:
            found.append(label.split(":")[0] + "(" + repr(raw) + ")")
    if payload.replace("\\", "\\\\") in text and payload not in text:
        found.append("js_backslash_escape")
    return sorted(set(found))


@register
class XSSPlugin(Plugin):
    name = "xss"
    version = "0.2"
    title = "跨站脚本（反射型/存储型）"
    supported_locations = (ParamLocation.QUERY, ParamLocation.FORM)

    def __init__(self, browser=None) -> None:
        self.browser = browser

    # ------------------------------------------------------------------
    def run(self, ctx: ScanContext) -> PluginResult:
        result = PluginResult(module=self.name, status=ModuleStatus.COMPLETED,
                              points_total=1, points_done=1)
        template = ctx.request_template
        param = ctx.parameter
        client = ctx.session

        marker = f"vsmk{_token(10)}"
        overrides = build_overrides(template, param, marker)
        resp = client.replay(template, overrides=overrides, allow_redirect=True)
        result.requests_made += 1
        if resp.error:
            result.status = ModuleStatus.FAILED
            result.error = resp.error
            return result

        evidence: List[EvidenceRecord] = []
        # 存储型优先：POST 接口的响应常常直接重渲染“刚刚写入”的数据，
        # 若先走反射分支会把持久化内容误报成反射型。显式开启时才执行。
        if bool(ctx.limits.get("xss_stored")) and template.method.upper() == "POST":
            stored = self._stored_check(ctx, template, param, resp, evidence, result)
            if stored is not None:
                result.findings = [stored]
                ctx.evidence_store.extend(evidence)
                return result

        positions = find_all(resp.text, marker, limit=3)
        if not positions:
            return self._dom_hint(ctx, result, marker, resp.text or "")

        # 非 HTML 响应里的字符串反射不构成 XSS
        if "html" not in (resp.content_type or "").lower():
            result.status = ModuleStatus.COMPLETED
            result.unsupported_reason = (
                f"non-HTML response ({resp.content_type or 'unknown'}): 字符串反射不作为 XSS 证据"
            )
            return result

        csp = resp.headers.get("content-security-policy", "")
        contexts: List[Dict[str, Any]] = []

        for pos in positions:
            c = _context_at(resp.text, pos)
            contexts.append({
                "context": c,
                "supported": c in SUPPORTED_CONTEXTS,
                "snippet": resp.text[max(0, pos - 120):pos + 200],
                "offset": pos,
            })
            evidence.append(EvidenceRecord(
                probe_id=f"xss-reflect-{param.name}-{_uniq()}",
                kind="http",
                label=f"反射定位：{c}",
                request_summary=client.summarize(template, overrides),
                response_snippet=contexts[-1]["snippet"],
                diff_summary=f"唯一标记 {marker} 在偏移 {pos} 反射，上下文 {c}",
                extra={"marker": marker, "context": c, "content_type": resp.content_type,
                       "csp": csp, "supported": c in SUPPORTED_CONTEXTS},
            ))

        primary = next((c for c in contexts if c["supported"]), contexts[0])
        executions: List[Dict[str, Any]] = []
        encoding_notes: List[str] = []
        executed = False
        browser_result = None
        used_token = ""
        attempts = 0
        literal_reflections = 0

        for item in contexts:
            context = item["context"]
            if not item["supported"] or ctx.cancelled() or client.remaining_budget() < 3:
                continue
            token = _token(10)
            for payload in _payloads(context, token):
                if ctx.cancelled() or client.remaining_budget() < 2:
                    break
                check = client.replay(template, overrides=build_overrides(template, param, payload))
                result.requests_made += 1
                attempts += 1
                if check.error:
                    continue
                if payload in check.text:
                    literal_reflections += 1
                if payload not in check.text:
                    enc = detect_encoding(payload, check.text)
                    if enc:
                        encoding_notes.extend(enc)
                        evidence.append(EvidenceRecord(
                            probe_id=f"xss-enc-{param.name}-{_uniq()}",
                            kind="http",
                            label="输出编码生效（payload 被转义）",
                            request_summary=client.summarize(
                                template, build_overrides(template, param, payload)),
                            response_snippet=check.snippet(limit=600, anchor="&lt;"),
                            diff_summary=f"payload 未原样反射，检测到编码：{', '.join(sorted(set(enc)))}",
                            extra={"payload": payload, "context": context,
                                   "encoding": sorted(set(enc))},
                        ))
                    continue
                if self.browser is None:
                    continue
                browser_result = self._verify(
                    template, param, payload, token, context, check)
                executions.append({"payload": payload, "context": context,
                                   "result": browser_result.summary()})
                if browser_result.executed:
                    executed = True
                    used_token = token
                    evidence.append(EvidenceRecord(
                        probe_id=f"xss-exec-{param.name}-{_uniq()}",
                        kind="browser",
                        label="浏览器执行确认（唯一标记回调）",
                        request_summary=client.summarize(
                            template, build_overrides(template, param, payload)),
                        response_snippet=check.snippet(limit=800),
                        diff_summary=f"token={token} 在页面 {browser_result.page_url} 触发绑定回调",
                        extra={"token": token, "payload": payload, "context": context,
                               "screenshot": browser_result.screenshot_path,
                               **browser_result.summary()},
                    ))
                    break
            if executed:
                break

        # ---- 存储型兜底（首轮回读未命中时再试一次） ---------------------
        if (not executed and bool(ctx.limits.get("xss_stored"))
                and template.method.upper() == "POST"):
            stored = self._stored_check(ctx, template, param, resp, evidence, result)
            if stored is not None:
                result.findings = [stored]
                ctx.evidence_store.extend(evidence)
                return result

        # 所有 payload 都被编码/过滤：属于“已修复/不可利用”，不作为发现
        if not executed and attempts > 0 and literal_reflections == 0:
            result.status = ModuleStatus.COMPLETED
            result.unsupported_reason = "输出编码生效：payload 未原样反射"
            ctx.evidence_store.extend(evidence)
            return result

        # ---- 输出 ------------------------------------------------------
        if executed and browser_result is not None:
            result.findings = [FindingRecord(
                rule_id="xss.reflected_executed",
                category="xss",
                title="反射型跨站脚本（浏览器验证已执行）",
                url=template.url,
                method=template.method,
                parameter_location=param.location,
                parameter_name=param.name,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                status=FindingStatus.CONFIRMED,
                remediation=_REMEDIATION_XSS,
                detail={
                    "context": primary["context"],
                    "contexts": [c["context"] for c in contexts],
                    "marker": marker,
                    "token": used_token,
                    "payload": executions[-1]["payload"] if executions else "",
                    "executions": executions,
                    "encoding": "raw",
                    "csp": csp,
                    "csp_analysis": csp_inline_reason(csp),
                },
                evidence=evidence,
            )]
            result.status = ModuleStatus.COMPLETED
        else:
            reason = self._lead_reason(contexts, encoding_notes, csp, browser_result)
            result.findings = [FindingRecord(
                rule_id="xss.reflected_lead",
                category="xss",
                title=self._lead_title(primary["context"]),
                url=template.url,
                method=template.method,
                parameter_location=param.location,
                parameter_name=param.name,
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                status=FindingStatus.LEAD,
                remediation=_REMEDIATION_XSS,
                detail={
                    "context": primary["context"],
                    "contexts": [c["context"] for c in contexts],
                    "supported_contexts": [c["context"] for c in contexts if c["supported"]],
                    "marker": marker,
                    "executions": executions,
                    "encoding": "raw",
                    "encoding_notes": sorted(set(encoding_notes)),
                    "csp": csp,
                    "csp_analysis": csp_inline_reason(csp),
                    "unsupported_reason": reason,
                },
                evidence=evidence,
            )]
            result.status = ModuleStatus.PARTIAL
            result.unsupported_reason = reason
            if not primary["supported"]:
                result.points_unsupported = 1

        ctx.evidence_store.extend(evidence)
        return result

    # ------------------------------------------------------------------
    @staticmethod
    def _lead_title(context: str) -> str:
        if context not in SUPPORTED_CONTEXTS:
            return f"反射型 XSS 线索（上下文 {context} 暂未支持验证）"
        return "反射型 XSS 线索（反射已确认，执行未确认）"

    @staticmethod
    def _lead_reason(contexts, encoding_notes, csp, browser_result) -> str:
        if not any(c["supported"] for c in contexts):
            return f"上下文不受支持：{', '.join(sorted({c['context'] for c in contexts}))}"
        if browser_result is not None and browser_result.blocked_reason:
            reason = browser_result.blocked_reason
        elif encoding_notes:
            reason = "输出编码生效，payload 未原样反射"
        else:
            reason = "未观察到唯一标记的绑定回调"
        analysis = csp_inline_reason(csp)
        if analysis:
            reason += f"；{analysis}"
        return reason

    def _verify(self, template, param, payload, token, context, check):
        if self.browser is None:
            return None
        if template.method.upper() == "GET":
            from urllib.parse import urlencode, urlsplit, urlunsplit
            params = {p.name: p.original_value for p in template.parameters
                      if p.location == ParamLocation.QUERY}
            params[param.name] = payload
            parsed = urlsplit(template.url)
            target_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                     urlencode(params), ""))
            return self.browser.verify_get(
                target_url, token, click_trigger=(context == CTX_URL_ATTR))
        return self.browser.verify_form_submit(
            template.source_url or "", param.name, payload, token, template.url)

    # ------------------------------------------------------------------
    def _dom_hint(self, ctx: ScanContext, result: PluginResult, marker: str,
                  text: str) -> PluginResult:
        """没有 HTML 反射时，判断参数值是否流向 DOM Sink（疑似 DOM XSS）。

        先静态判断参数名是否出现在内联脚本中；若浏览器可用且允许，
        再用 init script Hook innerHTML / document.write / eval / location，
        看到本次标记真正流入 Sink 才升级为确认，否则仍只给线索。
        """
        template, param, client = ctx.request_template, ctx.parameter, ctx.session
        script_chunks = re.findall(r"<script[^>]*>(.*?)</script>", text, re.S | re.I)
        if not any(param.name in chunk for chunk in script_chunks):
            return result

        evidence = [EvidenceRecord(
            probe_id=f"xss-dom-{param.name}-{_uniq()}",
            kind="http",
            label="疑似 DOM XSS（参数名出现在内联脚本中）",
            request_summary=client.summarize(
                template, build_overrides(template, param, marker)),
            response_snippet=text[:800],
            diff_summary=f"参数名 {param.name!r} 出现在内联脚本里，但标记未在 HTML 中反射",
            extra={"marker": marker},
        )]

        sink_hit = None
        executed = False
        sink_token = ""
        target_url = ""
        if (self.browser is not None and ctx.limits.get("xss_dom", True)
                and template.method.upper() == "GET"):
            target_url = self._get_url_with_payload(template, param, marker)
            sink = self.browser.verify_dom_sink(target_url, marker)
            if sink.get("hit"):
                sink_hit = sink
                evidence.append(EvidenceRecord(
                    probe_id=f"xss-dom-sink-{param.name}-{_uniq()}",
                    kind="browser",
                    label="DOM Sink 命中（标记流入危险 Sink）",
                    request_summary={"url": target_url},
                    response_snippet="",
                    diff_summary="；".join(f"{h['sink']}: {h['value'][:120]}"
                                           for h in sink.get("sinks", [])),
                    extra={"sinks": sink.get("sinks", []), "page_url": sink.get("page_url", "")},
                ))
                # 针对命中的 Sink 构造可执行 payload，尝试升级为“已执行”
                sink_name = sink["sinks"][0]["sink"]
                sink_token = _token(10)
                cb = f"__vulnscan_report('{sink_token}')"
                if sink_name in ("innerHTML", "document.write"):
                    payload = f"<img src=x onerror=\"{cb}\">"
                elif sink_name == "eval":
                    payload = cb
                else:
                    payload = f"javascript:{cb}"
                exec_url = self._get_url_with_payload(template, param, payload)
                exec_res = self.browser.verify_get(exec_url, sink_token)
                executed = bool(exec_res.executed)
                evidence.append(EvidenceRecord(
                    probe_id=f"xss-dom-exec-{param.name}-{_uniq()}",
                    kind="browser",
                    label="DOM XSS 执行尝试",
                    request_summary={"url": exec_url},
                    response_snippet="",
                    diff_summary=(f"sink={sink_name} payload={payload} "
                                  f"executed={executed}"),
                    extra={"sink": sink_name, "payload": payload,
                           **exec_res.summary()},
                ))

        if sink_hit:
            result.findings = [FindingRecord(
                rule_id="xss.dom_executed" if executed else "xss.dom_sink",
                category="xss",
                title=("DOM 型 XSS（已确认执行）" if executed
                       else "DOM 型 XSS（标记流入危险 Sink）"),
                url=template.url,
                method=template.method,
                parameter_location=param.location,
                parameter_name=param.name,
                severity=Severity.HIGH if executed else Severity.MEDIUM,
                confidence=Confidence.HIGH if executed else Confidence.MEDIUM,
                status=FindingStatus.CONFIRMED,
                remediation=_REMEDIATION_XSS,
                detail={
                    "context": "dom",
                    "marker": marker,
                    "sinks": sink_hit.get("sinks", []),
                    "executed": executed,
                    "page_url": sink_hit.get("page_url", ""),
                    "token": sink_token,
                    "note": ("标记通过前端脚本流入 innerHTML/document.write 等 Sink"
                             + ("，并成功执行" if executed else "；执行未确认，可能被编码或条件限制")),
                },
                evidence=evidence,
            )]
            if not executed:
                result.status = ModuleStatus.PARTIAL
            ctx.evidence_store.extend(evidence)
            return result

        result.findings = [FindingRecord(
            rule_id="xss.dom_lead",
            category="xss",
            title="疑似 DOM 型 XSS（未验证）",
            url=template.url,
            method=template.method,
            parameter_location=param.location,
            parameter_name=param.name,
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,
            status=FindingStatus.LEAD,
            remediation=_REMEDIATION_XSS,
            detail={
                "context": "dom",
                "marker": marker,
                "unsupported_reason": (
                    "参数名出现在内联脚本中，但未观察到标记流入 DOM Sink"
                    if self.browser is not None else
                    "参数值仅出现在内联脚本中，当前无浏览器可用，未做运行时验证"
                ),
            },
            evidence=evidence,
        )]
        result.status = ModuleStatus.PARTIAL
        result.unsupported_reason = "疑似 DOM XSS，未取得运行时证据"
        ctx.evidence_store.extend(evidence)
        return result

    @staticmethod
    def _get_url_with_payload(template, param, payload: str) -> str:
        from urllib.parse import urlencode, urlsplit, urlunsplit

        params = {p.name: p.original_value for p in template.parameters
                  if p.location == ParamLocation.QUERY}
        params[param.name] = payload
        parsed = urlsplit(template.url)
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                           urlencode(params), ""))


    def _stored_check(self, ctx: ScanContext, template, param, first_resp,
                      evidence: List[EvidenceRecord], result: PluginResult) -> Optional[FindingRecord]:
        """存储型：提交 payload → 回读来源页 → 浏览器确认。

        只对已显式放行的写操作模板执行（安全层保证），并要求设置 xss_stored。
        """
        client = ctx.session
        read_path = str(ctx.limits.get("xss_stored_read_path") or "")
        read_url = read_path or template.source_url
        if not read_url:
            return None

        token = _token(10)
        payload = f"<script>__vulnscan_report('{token}')</script>"
        submitted = client.replay(template, overrides=build_overrides(template, param, payload))
        result.requests_made += 1
        if submitted.error:
            return None

        readback = client.request("GET", read_url)
        result.requests_made += 1
        if readback.error or token not in (readback.text or ""):
            return None

        browser_result = None
        if self.browser is not None:
            browser_result = self.browser.verify_get(read_url, token)
        executed = bool(browser_result and browser_result.executed)

        evidence.append(EvidenceRecord(
            probe_id=f"xss-stored-{param.name}-{_uniq()}",
            kind="browser" if executed else "http",
            label="存储型回读" + ("并执行" if executed else "（未执行）"),
            request_summary=client.summarize(template, build_overrides(template, param, payload)),
            response_snippet=(readback.text or "")[:800],
            diff_summary=f"提交后回读 {read_url}，token {'出现' if token in (readback.text or '') else '未出现'}",
            extra={"token": token, "read_url": read_url,
                   "executed": executed,
                   **(browser_result.summary() if browser_result else {})},
        ))

        return FindingRecord(
            rule_id="xss.stored_executed" if executed else "xss.stored_lead",
            category="xss",
            title=("存储型跨站脚本（浏览器验证已执行）" if executed
                   else "存储型 XSS 线索（已回读，执行未确认）"),
            url=template.url,
            method=template.method,
            parameter_location=param.location,
            parameter_name=param.name,
            severity=Severity.HIGH if executed else Severity.MEDIUM,
            confidence=Confidence.HIGH if executed else Confidence.LOW,
            status=FindingStatus.CONFIRMED if executed else FindingStatus.LEAD,
            remediation=_REMEDIATION_XSS,
            detail={
                "context": "stored",
                "token": token,
                "payload": payload,
                "read_url": read_url,
                "executions": ([{"payload": payload, "context": "stored",
                                 "result": browser_result.summary()}] if browser_result else []),
                "unsupported_reason": "" if executed else "回读命中但浏览器未执行（可能被编码或 CSP 阻断）",
            },
            evidence=evidence,
        )

_REMEDIATION_XSS = (
    "对输出进行上下文相关的编码（HTML 文本用 HTML 实体编码，属性用属性编码，"
    "JavaScript 用 JS 编码，URL 用 URL 编码）；优先使用框架的自动转义；"
    "避免字符串拼接生成 HTML；部署严格 CSP 作为纵深防御；不要用 innerHTML 注入用户数据。"
)