"""越权访问检测（多账号比对）：用低权限账号 / 匿名身份重放只读接口。

判定依据：
- 主账号（高权限）访问某只读接口得到 200 与业务内容；
- 另一个账号（或匿名）访问同一接口，同样得到 200，且正文与主账号高度相似；
- 目标没有把请求重定向到登录页。

仅做只读 GET 比对，不提交任何写操作；相似度阈值与端点数量可配置。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlsplit

from ..auth import DEFAULT_LOGIN_PATHS
from ..baseline import normalize_text, shingle_similarity, text_similarity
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

LOGIN_HINTS = ("type=\"password\"", "type='password'", "name=\"password\"", "name='password'")

# 只对“像是需要授权的端点”做越权比对，避免把公告、文件列表等公共页面报成越权
PATH_HINTS = re.compile(
    r"/(admin|manage|management|user|users|account|accounts|role|roles|"
    r"permission|permissions|settings?|config|audit|logs?|order|orders|"
    r"invoice|payment|salary|report)(/|$)",
    re.IGNORECASE,
)
ID_PARAMS = {
    "id", "uid", "userid", "user_id", "account_id", "accountid", "order_id", "orderid",
    "file_id", "fileid", "pid", "cid", "employee_id", "employeeid", "record_id", "recordid",
}


def _is_sensitive_endpoint(url: str) -> bool:
    parsed = urlsplit(url)
    if PATH_HINTS.search(parsed.path or ""):
        return True
    return any(k.lower() in ID_PARAMS for k, _ in parse_qsl(parsed.query, keep_blank_values=True))


def _looks_like_login_page(text: str, url: str) -> bool:
    lowered = (text or "").lower()
    if any(hint in lowered for hint in LOGIN_HINTS):
        return True
    path = url.split("?")[0].rstrip("/").lower()
    return any(path.endswith(p.rstrip("/")) for p in DEFAULT_LOGIN_PATHS)


@register
class AuthzPlugin(Plugin):
    name = "authz"
    version = "0.1"
    title = "越权访问"
    supported_locations = ()
    task_level = True

    def run(self, ctx: ScanContext) -> PluginResult:
        cfg: Dict[str, Any] = dict(ctx.limits.get("authz") or {})
        result = PluginResult(module=self.name, status=ModuleStatus.COMPLETED,
                              points_total=0, points_done=0)
        accounts = list(ctx.accounts or [])
        endpoints = list(dict.fromkeys(ctx.endpoints or []))

        if not accounts:
            result.status = ModuleStatus.UNSUPPORTED
            result.unsupported_reason = (
                "没有比主账号权限更低的账号（或匿名身份）可供比对；"
                "请为账号设置 高/中/低 权限，并保证存在更低权限的账号"
            )
            return result
        if not endpoints:
            result.status = ModuleStatus.UNSUPPORTED
            result.unsupported_reason = "没有可用于越权比对的只读端点"
            return result

        max_endpoints = int(cfg.get("max_endpoints", 20))
        threshold = float(cfg.get("similarity_threshold", 0.95))
        path_prefixes = [str(p) for p in (cfg.get("path_prefixes") or []) if p]
        client = ctx.session
        endpoints = endpoints[:max_endpoints]
        result.points_total = len(endpoints)

        evidence: List[EvidenceRecord] = []
        findings: List[FindingRecord] = []

        for url in endpoints:
            if ctx.cancelled() or client.remaining_budget() < 3:
                break
            if _looks_like_login_page("", url):
                continue
            if not _is_sensitive_endpoint(url):
                continue
            if path_prefixes and not any(url.split("?")[0].startswith(p) for p in path_prefixes):
                continue
            primary = client.request("GET", url)
            result.requests_made += 1
            if not primary.ok or primary.status_code != 200:
                continue
            primary_text = primary.text or ""
            primary_norm = normalize_text(primary_text)
            if len(primary_norm) < 40 or _looks_like_login_page(primary_text, primary.url or url):
                continue

            result.points_done += 1
            for account in accounts:
                if ctx.cancelled() or client.remaining_budget() < 2:
                    break
                name = str(account.get("name") or "account")
                anonymous = bool(account.get("anonymous"))
                level = account.get("level") or ("anonymous" if anonymous else "low")
                headers = {} if anonymous else dict(account.get("headers") or {})
                resp = client.request_as(headers, "GET", url)
                result.requests_made += 1
                if not resp.ok or resp.status_code != 200:
                    continue
                body = resp.text or ""
                if _looks_like_login_page(body, resp.url or url):
                    continue
                secondary_norm = normalize_text(body)
                # 小页面用字符级相似度：Jaccard 会把“当前登录用户”这类
                # 少量差异放大，导致同构页面被判成不同内容。
                if len(primary_norm) + len(secondary_norm) <= 20000:
                    sim = text_similarity(primary_norm, secondary_norm)
                else:
                    sim = shingle_similarity(primary_norm, secondary_norm)
                if sim < threshold:
                    continue

                rule = ("authz.unauthenticated_access" if anonymous
                        else "authz.cross_account_access")
                title = ("未授权访问（匿名可读）" if anonymous
                         else f"越权访问（账号 {name} 可读）")
                evidence.append(EvidenceRecord(
                    probe_id=f"authz-{name}-{new_id()[:8]}",
                    kind="http",
                    label=f"{name} 读取 {url}",
                    request_summary={"method": "GET", "url": url,
                                     "anonymous": anonymous, "account": name},
                    response_snippet=body[:600],
                    diff_summary=(f"主账号 200，{name} 也返回 200，正文相似度 {sim:.3f}"
                                  f"（阈值 {threshold}）"),
                    extra={"account": name, "anonymous": anonymous, "level": level,
                           "similarity": round(sim, 4), "status": resp.status_code},
                ))
                findings.append(FindingRecord(
                    rule_id=rule,
                    category="authz",
                    title=f"{title}：{url}",
                    url=url,
                    method="GET",
                    parameter_location=ParamLocation.QUERY,
                    parameter_name=name,
                    severity=Severity.HIGH if anonymous else Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.CONFIRMED,
                    remediation=_REMEDIATION,
                    detail={
                        "context": "cross_account",
                        "account": name,
                        "anonymous": anonymous,
                        "level": level,
                        "similarity": round(sim, 4),
                        "threshold": threshold,
                        "note": ("匿名请求即可获得与主账号一致的业务内容" if anonymous
                                 else f"低权限账号 {name} 获得与主账号一致的业务内容"),
                    },
                    evidence=evidence[-1:],
                ))

        result.findings = findings
        if not findings and result.points_done:
            result.unsupported_reason = (
                f"比对 {result.points_done} 个端点，未发现跨账号/匿名可直接读取的内容"
            )
        ctx.evidence_store.extend(evidence)
        return result


_REMEDIATION = (
    "在每个业务接口做对象级授权校验：确认当前会话主体对该资源 ID 有访问权限；"
    "禁止仅凭前端隐藏或可预测 ID 控制访问；管理接口增加角色校验；"
    "未登录请求统一返回 401/403 或跳转登录。"
)