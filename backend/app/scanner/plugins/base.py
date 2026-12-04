"""插件基类与注册表。

约定（md 11.2）：输入 ScanContext → 输出 PluginResult。
未实现/不支持的输入点必须记为 unsupported，不能伪造发现或“扫描成功”。
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Type

from ..models import ModuleStatus, PluginResult, ScanContext


class Plugin(ABC):
    name: str = "base"
    version: str = "0.1"
    title: str = ""
    # 该插件能处理的参数位置
    supported_locations: tuple = ()

    @abstractmethod
    def run(self, ctx: ScanContext) -> PluginResult:
        """对单个参数执行检测，返回 PluginResult（可含多条 FindingRecord）。"""

    def supports(self, ctx: ScanContext) -> bool:
        return ctx.parameter.location in self.supported_locations

    @classmethod
    def unsupported(cls, ctx: ScanContext, reason: str) -> PluginResult:
        return PluginResult(
            module=cls.name,
            status=ModuleStatus.UNSUPPORTED,
            points_total=1,
            points_done=0,
            points_unsupported=1,
            unsupported_reason=reason,
        )


_REGISTRY: Dict[str, Type[Plugin]] = {}


def register(cls: Type[Plugin]) -> Type[Plugin]:
    _REGISTRY[cls.name] = cls
    return cls


def get_plugin(name: str, **kwargs) -> Plugin:
    if name not in _REGISTRY:
        raise KeyError(f"unknown plugin: {name}")
    return _REGISTRY[name](**kwargs)


def plugin_class(name: str) -> Optional[Type[Plugin]]:
    return _REGISTRY.get(name)


def available_plugins() -> List[str]:
    return sorted(_REGISTRY.keys())


def load_builtin_plugins() -> None:
    from . import authz, csrf, sqli, ssrf, upload, xss  # noqa: F401  注册副作用
