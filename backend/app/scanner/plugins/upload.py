"""文件上传检测：按“业务允许的类型策略”判断校验缺陷。

判定依据（不是“接口返回成功”就算漏洞）：
1. 先用允许类型做一次基线上传，确认接口确实可用；
2. 再用明确不允许的类型（如 .php/.jsp）上传，观察是否被接受；
3. 若配置了结果位置，回读文件并核对内容，确认文件真的落地、可访问；
4. 记录清理状态（配置了清理接口时自动清理）。

默认策略与结果位置都来自任务配置（`limits.upload`），未配置时返回 unsupported。
"""
from __future__ import annotations

import random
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

DEFAULT_BLOCKED = [".php", ".jsp", ".asp", ".aspx", ".exe", ".sh", ".phtml"]
# 失败标记必须是“拒绝结果”专用词。像“禁止上传可执行脚本”这种页面固定说明
# 会出现在每次响应里，用裸“禁止/denied”判断会把成功上传误判为失败。
DEFAULT_FAILURE_MARKERS = [
    "not allowed", "invalid file", "unsupported file", "file type not",
    "access denied", "upload failed", "upload rejected",
    "不允许上传", "禁止的脚本类型", "拒绝上传", "上传失败", "不支持的类型", "类型错误",
]
DEFAULT_SUCCESS_MARKERS = ["上传成功", "uploaded successfully", "upload success"]
# 各类型的“无害”内容：只带唯一标记，便于回读核对
CONTENT_TEMPLATE = "vulnscan upload probe {marker}\n"


MIME_BY_EXT = {
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
    ".gif": "image/gif", ".pdf": "application/pdf", ".txt": "text/plain",
    ".html": "text/html", ".svg": "image/svg+xml",
}


def _mime_for(ext: str) -> str:
    return MIME_BY_EXT.get((ext or "").lower(), "application/octet-stream")


def _token(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


@register
class UploadPlugin(Plugin):
    name = "upload"
    version = "0.1"
    title = "文件上传"
    supported_locations = (ParamLocation.UPLOAD,)

    def run(self, ctx: ScanContext) -> PluginResult:
        template, param = ctx.request_template, ctx.parameter
        client = ctx.session
        cfg: Dict[str, Any] = dict(ctx.limits.get("upload") or {})
        result = PluginResult(module=self.name, status=ModuleStatus.COMPLETED,
                              points_total=1, points_done=1)

        allowed = [str(x).lower() for x in (cfg.get("allowed_extensions") or [])]
        if not allowed:
            result.status = ModuleStatus.UNSUPPORTED
            result.points_unsupported = 1
            result.unsupported_reason = (
                "未配置允许上传的类型（limits.upload.allowed_extensions），无法判断策略是否被违反"
            )
            return result

        blocked = [str(x).lower() for x in (cfg.get("blocked_extensions") or DEFAULT_BLOCKED)]
        blocked = [x for x in blocked if x not in allowed][:3]
        field = str(cfg.get("field") or param.name or "file")
        failure_markers = [str(x).lower() for x in (cfg.get("failure_markers") or DEFAULT_FAILURE_MARKERS)]
        success_markers = [str(x).lower() for x in (cfg.get("success_markers") or DEFAULT_SUCCESS_MARKERS)]
        result_url_tpl = str(cfg.get("result_url_template") or "")
        cleanup_url_tpl = str(cfg.get("cleanup_url_template") or "")

        evidence: List[EvidenceRecord] = []
        findings: List[FindingRecord] = []

        def do_upload(filename: str, content: str, mime: str) -> Optional[Any]:
            form_data = {p.name: p.original_value for p in template.parameters
                         if p.location == ParamLocation.FORM and p.name != field}
            # 不能沿用模板的 Content-Type：multipart 的 boundary 必须由 httpx 生成，
            # 否则服务端会把请求当成表单解析，导致“允许类型也传不上去”。
            headers = {k: v for k, v in (template.headers or {}).items()
                       if k.lower() != "content-type"}
            try:
                return client.request(
                    template.method or "POST",
                    template.url,
                    data=form_data or None,
                    files={field: (filename, content.encode("utf-8"), mime)},
                    headers=headers,
                )
            except StateChangingBlocked:
                raise

        def accepted(resp, marker: str) -> bool:
            if resp is None or not resp.ok:
                return False
            if resp.status_code >= 400:
                return False
            body = (resp.text or "").lower()
            # 明确成功提示优先于失败标记（页面常同时包含“禁止上传脚本”的说明文字）
            if any(m in body for m in success_markers):
                return True
            if any(m in body for m in failure_markers):
                return False
            return True

        def fetch_result(filename: str) -> Optional[Any]:
            if not result_url_tpl:
                return None
            url = result_url_tpl.replace("{name}", filename).replace("{field}", field)
            try:
                return client.request("GET", url)
            except Exception:
                return None

        # ---- 1. 基线：允许类型 ------------------------------------------
        base_marker = f"vs{_token()}"
        base_name = f"vs_{base_marker}{allowed[0]}"
        try:
            base_resp = do_upload(base_name, CONTENT_TEMPLATE.format(marker=base_marker),
                                  _mime_for(allowed[0]))
        except StateChangingBlocked as exc:
            result.status = ModuleStatus.UNSUPPORTED
            result.points_unsupported = 1
            result.unsupported_reason = (
                f"上传接口属于写操作，被安全策略拦截；如需测试请在 allowed_stateful_paths 放行：{exc}"
            )
            return result
        result.requests_made += 1

        base_ok = accepted(base_resp, base_marker)
        evidence.append(EvidenceRecord(
            probe_id=f"upload-base-{new_id()[:8]}",
            kind="http",
            label=f"基线上传（允许类型 {allowed[0]}）",
            request_summary={"method": template.method, "url": template.url,
                             "file": base_name, "field": field,
                             "mime": _mime_for(allowed[0])},
            response_snippet=(base_resp.text or "")[:600] if base_resp is not None else "",
            diff_summary=f"允许类型上传 {'被接受' if base_ok else '未被接受'}",
            extra={"filename": base_name, "accepted": base_ok,
                   "status": getattr(base_resp, "status_code", 0)},
        ))

        if not base_ok:
            result.status = ModuleStatus.UNSUPPORTED
            result.points_unsupported = 1
            result.unsupported_reason = "基线上传未被接受，无法判断类型校验（接口参数或策略可能配置有误）"
            ctx.evidence_store.extend(evidence)
            return result

        # ---- 2. 不允许的类型 ---------------------------------------------
        accepted_blocked: List[Dict[str, Any]] = []
        for ext in blocked:
            if ctx.cancelled() or client.remaining_budget() < 3:
                break
            marker = f"vs{_token()}"
            filename = f"vs_{marker}{ext}"
            content = CONTENT_TEMPLATE.format(marker=marker)
            try:
                resp = do_upload(filename, content, _mime_for(ext))
            except StateChangingBlocked as exc:
                result.unsupported_reason = f"写操作被拦截：{exc}"
                break
            result.requests_made += 1
            ok = accepted(resp, marker)
            fetched = fetch_result(filename) if ok else None
            if fetched is not None:
                result.requests_made += 1
            retrievable = bool(fetched is not None and fetched.ok and marker in (fetched.text or ""))

            evidence.append(EvidenceRecord(
                probe_id=f"upload-probe-{ext.strip('.')}-{new_id()[:8]}",
                kind="http",
                label=f"不允许的类型 {ext}",
                request_summary={"method": template.method, "url": template.url,
                                 "file": filename, "field": field,
                                 "mime": _mime_for(ext)},
                response_snippet=(resp.text or "")[:600],
                diff_summary=(f"{ext} 上传{'被接受' if ok else '被拒绝'}；"
                              f"回读{'命中标记' if retrievable else ('未配置或未命中')}"),
                extra={"filename": filename, "accepted": ok, "retrievable": retrievable,
                       "status": getattr(resp, "status_code", 0)},
            ))
            if ok:
                accepted_blocked.append({"ext": ext, "filename": filename,
                                         "retrievable": retrievable})
            # 清理
            if cleanup_url_tpl:
                cleanup_url = cleanup_url_tpl.replace("{name}", filename).replace("{field}", field)
                try:
                    cleanup_resp = client.request(str(cfg.get("cleanup_method") or "GET"), cleanup_url)
                    result.requests_made += 1
                    evidence.append(EvidenceRecord(
                        probe_id=f"upload-clean-{ext.strip('.')}-{new_id()[:8]}",
                        kind="http",
                        label=f"清理 {filename}",
                        request_summary={"method": cfg.get("cleanup_method") or "GET",
                                         "url": cleanup_url},
                        response_snippet=(cleanup_resp.text or "")[:300],
                        diff_summary=f"清理状态 {cleanup_resp.status_code}",
                        extra={"filename": filename},
                    ))
                except StateChangingBlocked:
                    evidence.append(EvidenceRecord(
                        probe_id=f"upload-clean-{ext.strip('.')}-{new_id()[:8]}",
                        kind="http",
                        label="清理被安全策略拦截",
                        request_summary={"url": cleanup_url_tpl},
                        response_snippet="",
                        diff_summary="未执行清理，请人工删除测试文件",
                        extra={"filename": filename, "cleanup": "blocked"},
                    ))

        # ---- 3. 结论 ------------------------------------------------------
        if accepted_blocked:
            retrievable_any = any(x["retrievable"] for x in accepted_blocked)
            ext_list = ", ".join(x["ext"] for x in accepted_blocked)
            findings.append(FindingRecord(
                rule_id="upload.type_bypass" if retrievable_any else "upload.type_accepted",
                category="upload",
                title=("文件上传类型校验缺陷（文件已落地并可访问）" if retrievable_any
                       else "文件上传类型校验不足（不允许的类型被接受）"),
                url=template.url,
                method=template.method,
                parameter_location=param.location,
                parameter_name=field,
                severity=Severity.HIGH if retrievable_any else Severity.MEDIUM,
                confidence=Confidence.HIGH if retrievable_any else Confidence.MEDIUM,
                status=FindingStatus.CONFIRMED,
                remediation=_REMEDIATION_UPLOAD,
                detail={
                    "context": "upload",
                    "allowed_extensions": allowed,
                    "accepted_blocked_extensions": [x["ext"] for x in accepted_blocked],
                    "files": accepted_blocked,
                    "retrievable": retrievable_any,
                    "note": (f"业务不允许的类型（{ext_list}）被服务端接受"
                             + ("，且可通过结果地址读取" if retrievable_any else "")),
                },
                evidence=evidence,
            ))
        elif not blocked:
            result.unsupported_reason = "没有可测试的不允许类型"

        result.findings = findings
        ctx.evidence_store.extend(evidence)
        return result


_REMEDIATION_UPLOAD = (
    "以允许列表校验扩展名与 MIME，不要只依赖前端或 Content-Type；"
    "校验文件真实类型（魔数）；重命名存储并放到 Web 根目录之外；"
    "禁止上传目录执行脚本（Nginx/Apache 配置 + 文件系统权限）；"
    "对图片做二次渲染；限制文件大小并做病毒扫描。"
)