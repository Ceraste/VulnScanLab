"""CSRF 模块（第 2 周实现，当前为占位）。

占位插件明确返回 UNSUPPORTED。计划：
- 输入测试账号会话、状态修改请求、目标动作前后状态的读取方式
- 记录正常业务流程中的 Token、Origin/Referer 与 Cookie 行为
- 缺少 Token 仅作线索；用跨站本地页面在浏览器中发起真实请求
- 结合浏览器是否携带认证信息、服务端业务状态是否改变来确认
- 区分“站点”和“源”：同主机不同端口跨源但通常同站
"""
from __future__ import annotations

from ..models import ModuleStatus, PluginResult, ScanContext
from .base import Plugin, register


@register
class CSRFPlugin(Plugin):
    name = "csrf"
    version = "0.0"
    title = "CSRF（未实现）"
    supported_locations = ()

    def run(self, ctx: ScanContext) -> PluginResult:
        return PluginResult(
            module=self.name,
            status=ModuleStatus.UNSUPPORTED,
            points_total=1,
            points_done=0,
            points_unsupported=1,
            unsupported_reason="csrf 模块尚未实现：需配置状态修改请求、前后状态读取方式与跨站测试环境",
        )