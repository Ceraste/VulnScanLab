"""SSRF 模块（第 3 周实现，当前为占位）。

占位插件明确返回 UNSUPPORTED。计划：
- 输入疑似 URL 参数的请求模板、允许访问范围、受控回调服务地址
- 每个探测生成独立随机标记并写入回调 URL
- 目标服务器访问回调服务 → 回调服务记录时间/路径/标记 → 关联任务与探测编号
- 区分正常允许的外部抓取与违反配置的目标地址限制
- 探测阶段由 HTTP 客户端提交请求，避免浏览器自行加载造成回调误判
"""
from __future__ import annotations

from ..models import ModuleStatus, PluginResult, ScanContext
from .base import Plugin, register


@register
class SSRFPlugin(Plugin):
    name = "ssrf"
    version = "0.0"
    title = "SSRF（未实现）"
    supported_locations = ()

    def run(self, ctx: ScanContext) -> PluginResult:
        return PluginResult(
            module=self.name,
            status=ModuleStatus.UNSUPPORTED,
            points_total=1,
            points_done=0,
            points_unsupported=1,
            unsupported_reason="ssrf 模块尚未实现：需配置回调服务地址与允许访问范围",
        )