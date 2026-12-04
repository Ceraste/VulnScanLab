"""CSRF 检测：在“缺失令牌 + 跨站来源”条件下验证业务状态是否真的被改变。

判定依据：
1. 先读取当前业务状态（read_url）；
2. 去掉防 CSRF 令牌、带上跨站 Origin/Referer，提交一次可恢复的修改；
3. 再读一次状态，只有**状态确实改变**才认定存在缺陷；
4. 无论结果如何都尝试恢复原值，并记录恢复状态。

仅“页面没有 Token”“伪造 Origin 返回 200”都不足以确认。
写操作默认被安全层拦截，需要在 allowed_stateful_paths 中显式放行。
"""
from __future__ import annotations

import random
import re
import string
from typing import Any, Dict, List, Optional

from ..http_client import StateChangingBlocked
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
from .base import Plugin, register


def _detect_samesite(headers: Dict[str, str]) -> str:
    """从响应的 Set-Cookie 里解析 SameSite 属性（取第一个出现的）。"""
    raw = ""
    for key, value in (headers or {}).items():
        if key.lower() == "set-cookie":
            raw = str(value)
            break
    if not raw:
        return ""
    match = re.search(r"samesite\s*=\s*(lax|strict|none)", raw, re.IGNORECASE)
    return match.group(1).lower() if match else ""


def _token(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


@register
class CSRFPlugin(Plugin):
    name = "csrf"
    version = "0.1"
    title = "CSRF"
    supported_locations = (ParamLocation.FORM,)

    def run(self, ctx: ScanContext) -> PluginResult:
        template, param = ctx.request_template, ctx.parameter
        client = ctx.session
        cfg: Dict[str, Any] = dict(ctx.limits.get("csrf") or {})
        result = PluginResult(module=self.name, status=ModuleStatus.COMPLETED,
                              points_total=1, points_done=1)

        read_url = str(cfg.get("read_url") or "")
        probe_field = str(cfg.get("probe_field") or "")
        token_field = str(cfg.get("token_field") or "")
        if not read_url or not probe_field:
            result.status = ModuleStatus.UNSUPPORTED
            result.points_unsupported = 1
            result.unsupported_reason = "未配置 CSRF 测试参数（需 limits.csrf.read_url 与 probe_field）"
            return result

        # 只在 probe_field 这个参数上执行一次，避免同一表单被反复提交
        if param.name != probe_field:
            return result

        origin = str(cfg.get("origin") or "https://evil.example")
        # SameSite 判定：Lax/Strict 下真实浏览器跨站 POST 不会携带会话，
        # HTTP 层“改成功了”并不能复现，只能算线索。
        samesite = str(cfg.get("cookie_samesite") or "").lower()
        probe_value = str(cfg.get("probe_value_template") or "vs-{token}@example.test").format(
            token=_token())
        restore_value = str(cfg.get("restore_value") or param.original_value or "")
        # 追加型接口（发布公告、留言等）没有删除能力，恢复原值无从谈起，
        # 只能如实记录“测试数据已写入”。确认 CSRF 不依赖恢复是否成功。
        append_only = bool(cfg.get("append_only"))
        evidence: List[EvidenceRecord] = []

        # ---- 1. 读取基线状态 ---------------------------------------------
        before = client.request("GET", read_url)
        result.requests_made += 1
        if not before.ok:
            result.status = ModuleStatus.FAILED
            result.points_done = 0
            result.error = f"读取状态页失败：{before.error or before.status_code}"
            return result
        if not samesite:
            # 响应里带 Set-Cookie 时自动解析
            samesite = _detect_samesite(before.headers)
        if not samesite:
            # 会话 Cookie 是在登录时下发的，状态页通常不会重发 Set-Cookie，
            # 这里看不到属性。现代浏览器对未声明 SameSite 的 Cookie 默认按
            # Lax 处理：跨站 POST 不携带会话，HTTP 层改状态不等于可利用。
            snapshot = {}
            if hasattr(client, "session_header_snapshot"):
                try:
                    snapshot = client.session_header_snapshot() or {}
                except Exception:  # noqa: BLE001
                    snapshot = {}
            if any(str(k).lower() == "cookie" and str(v).strip()
                   for k, v in snapshot.items()):
                samesite = "default-lax"

        # ---- 2. 构造缺失令牌 + 跨站来源的提交 -----------------------------
        data = {p.name: p.original_value for p in template.parameters
                if p.location == ParamLocation.FORM}
        # 空着的必填兄弟字段会让服务端静默丢弃提交，CSRF 会被误判为“未改变状态”
        for key, value in list(data.items()):
            if key != probe_field and (value is None or str(value).strip() == ""):
                data[key] = "vulnscan"
        data[probe_field] = probe_value
        if token_field:
            data.pop(token_field, None)

        attack_headers = {
            "Origin": origin,
            "Referer": origin.rstrip("/") + "/attack.html",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        try:
            attack = client.request(template.method or "POST", template.url,
                                    data=data, headers=attack_headers)
        except StateChangingBlocked as exc:
            result.status = ModuleStatus.UNSUPPORTED
            result.points_unsupported = 1
            result.unsupported_reason = (
                f"状态修改接口属于写操作，被安全策略拦截；如需测试请在 "
                f"allowed_stateful_paths 放行：{exc}"
            )
            return result
        result.requests_made += 1

        evidence.append(EvidenceRecord(
            probe_id=f"csrf-attack-{new_id()[:8]}",
            kind="http",
            label="缺失令牌 + 跨站来源的提交",
            request_summary={"method": template.method, "url": template.url,
                             "data": data, "headers": attack_headers},
            response_snippet=(attack.text or "")[:600],
            diff_summary=(f"移除令牌字段 {token_field or '(无)'}，"
                          f"Origin={origin}，响应 {attack.status_code}"),
            extra={"probe_field": probe_field, "probe_value": probe_value,
                   "token_removed": bool(token_field)},
        ))

        # ---- 3. 复查状态 --------------------------------------------------
        after = client.request("GET", read_url)
        result.requests_made += 1
        changed = bool(after.ok and probe_value in (after.text or ""))

        evidence.append(EvidenceRecord(
            probe_id=f"csrf-verify-{new_id()[:8]}",
            kind="http",
            label="状态复查",
            request_summary={"method": "GET", "url": read_url},
            response_snippet=(after.text or "")[:600],
            diff_summary=(f"探测值{'出现在' if changed else '未出现在'}状态页"),
            extra={"probe_value_present": changed, "status": after.status_code},
        ))

        # ---- 4. 恢复原值 --------------------------------------------------
        restored = False
        if changed and append_only:
            evidence.append(EvidenceRecord(
                probe_id=f"csrf-restore-{new_id()[:8]}",
                kind="http",
                label="追加型接口，未自动恢复",
                request_summary={"method": template.method, "url": template.url},
                response_snippet="",
                diff_summary=f"接口只支持新增不支持删除，测试数据 {probe_value!r} 需人工清理",
                extra={"restored": False, "append_only": True,
                       "probe_value": probe_value},
            ))
        elif changed:
            restore_data = dict(data)
            restore_data[probe_field] = restore_value
            try:
                restore_resp = client.request(template.method or "POST", template.url,
                                              data=restore_data)
                result.requests_made += 1
                check = client.request("GET", read_url)
                result.requests_made += 1
                restored = bool(check.ok and probe_value not in (check.text or ""))
                evidence.append(EvidenceRecord(
                    probe_id=f"csrf-restore-{new_id()[:8]}",
                    kind="http",
                    label="恢复原值",
                    request_summary={"method": template.method, "url": template.url,
                                     "data": {probe_field: restore_value}},
                    response_snippet=(restore_resp.text or "")[:300],
                    diff_summary=f"恢复{'成功' if restored else '未确认，请人工核对'}",
                    extra={"restored": restored},
                ))
            except StateChangingBlocked:
                evidence.append(EvidenceRecord(
                    probe_id=f"csrf-restore-{new_id()[:8]}",
                    kind="http",
                    label="恢复请求被安全策略拦截",
                    request_summary={"url": template.url},
                    response_snippet="",
                    diff_summary="未执行恢复，请人工把该字段改回原值",
                    extra={"restored": False},
                ))

        # ---- 5. 结论 ------------------------------------------------------
        same_site_blocks = samesite in ("lax", "strict", "default-lax")
        if changed and same_site_blocks:
            result.findings = [FindingRecord(
                rule_id="csrf.missing_token_lead",
                category="csrf",
                title="CSRF 线索（缺失令牌，但会话 Cookie 的 SameSite 阻止跨站携带）",
                url=template.url,
                method=template.method,
                parameter_location=ParamLocation.FORM,
                parameter_name=probe_field,
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                status=FindingStatus.LEAD,
                remediation=_REMEDIATION_CSRF,
                detail={
                    "context": "state_change_http_only",
                    "probe_field": probe_field,
                    "samesite": samesite,
                    "state_changed": True,
                    "restored": restored,
                    "unsupported_reason": (
                        ("会话 Cookie 未显式声明 SameSite，现代浏览器默认按 Lax 处理，"
                         "真实浏览器跨站 POST 不会携带会话"
                         if samesite == "default-lax" else
                         f"会话 Cookie 的 SameSite={samesite}，真实浏览器跨站 POST 不会携带会话")
                        + "；HTTP 客户端能改状态不代表可被跨站利用"
                    ),
                },
                evidence=evidence,
            )]
            result.status = ModuleStatus.PARTIAL
            result.unsupported_reason = f"SameSite={samesite}，跨站场景不可复现"
            ctx.evidence_store.extend(evidence)
            return result

        if changed:
            result.findings = [FindingRecord(
                rule_id="csrf.state_change",
                category="csrf",
                title="跨站请求伪造（缺失令牌且跨站来源下状态被修改）",
                url=template.url,
                method=template.method,
                parameter_location=ParamLocation.FORM,
                parameter_name=probe_field,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                status=FindingStatus.CONFIRMED,
                remediation=_REMEDIATION_CSRF,
                detail={
                    "context": "state_change",
                    "probe_field": probe_field,
                    "probe_value": probe_value,
                    "token_field": token_field,
                    "origin": origin,
                    "samesite": samesite or "unknown",
                    "state_changed": True,
                    "restored": restored,
                    "note": ("移除防 CSRF 令牌并携带跨站 Origin 后，业务状态仍被修改。"
                             + ("测试字段已恢复原值。" if restored
                                else "测试字段未能自动恢复，请人工核对。")),
                },
                evidence=evidence,
            )]
        else:
            result.unsupported_reason = (
                "缺失令牌 + 跨站来源的提交未改变业务状态（服务端校验了令牌或来源）"
            )

        ctx.evidence_store.extend(evidence)
        return result


_REMEDIATION_CSRF = (
    "对状态修改请求校验防 CSRF 令牌（与会话绑定、一次性）；"
    "校验 Origin/Referer；会话 Cookie 设置 SameSite=Lax 或 Strict；"
    "敏感操作要求二次确认或重新认证。"
)