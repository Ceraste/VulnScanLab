"""SSRF（服务端请求伪造）检测：受控回调 + 探测编号关联。

判定依据：
- 目标服务器主动访问了我们控制的回调地址（回调服务记录到本次唯一 token）；
- 仅“参数像 URL”或“参数存在”不构成结论；
- 探测请求由 HTTP 客户端提交，不使用浏览器，避免浏览器自己加载造成误判。

限制：
- 回调服务只监听回环地址，因此**仅对本地/回环目标有效**；
  远程目标需要可公网访问的回调地址，当前版本遇到远程目标会明确返回 unsupported。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from ..callback import CallbackServer, LocalOOBProvider, OOBProvider, is_loopback_url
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
from ..mutate import build_overrides
from .base import Plugin, register

URL_PARAM_NAME_RE = re.compile(
    r"(url|uri|link|href|src|target|dest|destination|redirect|next|return|callback|"
    r"webhook|feed|image|img|avatar|file|path|host|domain|proxy|fetch|load|remote|site|open)",
    re.IGNORECASE,
)
URL_VALUE_RE = re.compile(r"^(https?://|//|[a-z0-9.-]+:\d{2,5}(/|$))", re.IGNORECASE)


def looks_like_url_parameter(name: str, value: str) -> bool:
    if URL_VALUE_RE.match((value or "").strip()):
        return True
    return bool(URL_PARAM_NAME_RE.search(name or ""))


@register
class SSRFPlugin(Plugin):
    name = "ssrf"
    version = "0.1"
    title = "SSRF"
    supported_locations = (ParamLocation.QUERY, ParamLocation.FORM, ParamLocation.JSON)

    def __init__(self, callback: Optional[CallbackServer] = None,
                 oob: Optional[OOBProvider] = None) -> None:
        self.callback = callback
        self.oob = oob

    def run(self, ctx: ScanContext) -> PluginResult:
        template, param = ctx.request_template, ctx.parameter
        client = ctx.session
        result = PluginResult(module=self.name, status=ModuleStatus.COMPLETED,
                              points_total=1, points_done=1)

        if not looks_like_url_parameter(param.name, param.original_value):
            result.status = ModuleStatus.UNSUPPORTED
            result.points_unsupported = 1
            result.unsupported_reason = "参数名与取值都不像 URL，未做 SSRF 探测"
            return result

        provider = self.oob
        if provider is None and self.callback is not None:
            provider = LocalOOBProvider(self.callback)
        target_is_loopback = is_loopback_url(template.url)
        if provider is None:
            result.status = ModuleStatus.UNSUPPORTED
            result.points_unsupported = 1
            result.unsupported_reason = "回调服务未启动"
            return result
        if isinstance(provider, LocalOOBProvider) and not target_is_loopback:
            result.status = ModuleStatus.UNSUPPORTED
            result.points_unsupported = 1
            result.unsupported_reason = (
                "目标不在回环地址，本地回调服务无法被目标访问；"
                "请配置 limits.oob.base_url（可公网访问的反连地址）"
            )
            return result
        if not provider.verifiable:
            result.status = ModuleStatus.UNSUPPORTED
            result.points_unsupported = 1
            result.unsupported_reason = (
                "外部反连平台未提供 poll_url，无法确认命中；"
                "请配置 limits.oob.poll_url 或使用本地目标"
            )
            return result

        wait_seconds = float(ctx.limits.get("ssrf_wait_seconds", 3.0))
        token = f"ssrf{new_id()[:8]}"
        payloads = [
            provider.url_for(token),
            provider.url_for(token, "?redirect=1"),
        ]

        evidence: List[EvidenceRecord] = []
        hit = None
        used_payload = ""
        for payload in payloads:
            if ctx.cancelled() or client.remaining_budget() < 3:
                break
            overrides = build_overrides(template, param, payload)
            try:
                resp = client.replay(template, overrides=overrides)
            except StateChangingBlocked as exc:
                result.status = ModuleStatus.UNSUPPORTED
                result.points_unsupported = 1
                result.unsupported_reason = (
                    f"写操作被安全策略拦截，如需测试请在 allowed_stateful_paths 放行：{exc}"
                )
                return result
            result.requests_made += 1
            events = provider.wait_for(token, timeout=wait_seconds)
            evidence.append(EvidenceRecord(
                probe_id=f"ssrf-probe-{param.name}-{new_id()[:8]}",
                kind="http",
                label="SSRF 回调探测",
                request_summary=client.summarize(template, overrides),
                response_snippet=resp.snippet(limit=600) if resp.ok else (resp.error or ""),
                diff_summary=(
                    f"payload={payload}；回调命中 {len(events)} 次"
                    if events else f"payload={payload}；{wait_seconds:.0f}s 内未收到回调"
                ),
                extra={"token": token, "callback_url": payload,
                       "events": [e.summary() for e in events]},
            ))
            if events:
                hit = events[0]
                used_payload = payload
                break

        if hit is None:
            # 没收到回调：可能是服务端做了限制，也可能是目标无法访问回环地址
            result.unsupported_reason = "未收到回调（可能已被限制，或目标无法访问本地回调）"
            ctx.evidence_store.extend(evidence)
            return result

        evidence.append(EvidenceRecord(
            probe_id=f"ssrf-callback-{param.name}-{new_id()[:8]}",
            kind="callback",
            label="回调服务收到目标请求",
            request_summary={"callback_url": used_payload},
            response_snippet="",
            diff_summary=(f"来源 {hit.client}，路径 {hit.path}，"
                          f"UA {hit.headers.get('user-agent', '')[:80]}"),
            extra={"token": token, "event": hit.summary()},
        ))

        result.findings = [FindingRecord(
            rule_id="ssrf.callback",
            category="ssrf",
            title="服务端请求伪造（回调已确认）",
            url=template.url,
            method=template.method,
            parameter_location=param.location,
            parameter_name=param.name,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.CONFIRMED,
            remediation=_REMEDIATION_SSRF,
            detail={
                "context": "callback",
                "token": token,
                "callback_url": used_payload,
                "client": hit.client,
                "user_agent": hit.headers.get("user-agent", ""),
                "note": "目标服务器主动访问了探测者控制的外部地址",
            },
            evidence=evidence,
        )]
        ctx.evidence_store.extend(evidence)
        return result


_REMEDIATION_SSRF = (
    "对用户可控的 URL 使用解析后校验：只允许允许列表内的主机与端口，"
    "禁止回环/内网/链路本地地址，跟随重定向后再次校验；"
    "禁止非必要协议（file/gopher/dict 等）；出网请求经固定代理并限制响应大小；"
    "云环境中注意元数据地址（169.254.169.254 等）的访问控制。"
)