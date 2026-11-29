"""文件上传模块（第 2 周实现，当前为占位）。

占位插件明确返回 UNSUPPORTED，不产生任何发现，也不伪装成“扫描成功”。
计划：
- 输入 multipart 上传请求模板、文件字段、允许类型、结果位置与清理方式
- 使用带唯一标记的无害小文件，测试扩展名/声明 MIME/内容之间的校验关系
- 对比允许类型与明确不允许的类型，验证是否真正保存、可访问或可下载
- 清理测试文件并记录清理状态
"""
from __future__ import annotations

from ..models import ModuleStatus, ParamLocation, PluginResult, ScanContext
from .base import Plugin, register


@register
class UploadPlugin(Plugin):
    name = "upload"
    version = "0.0"
    title = "文件上传（未实现）"
    supported_locations = (ParamLocation.UPLOAD,)

    def run(self, ctx: ScanContext) -> PluginResult:
        return PluginResult(
            module=self.name,
            status=ModuleStatus.UNSUPPORTED,
            points_total=1,
            points_done=0,
            points_unsupported=1,
            unsupported_reason="upload 模块尚未实现：需配置上传接口、允许类型策略、结果位置与清理方式",
        )