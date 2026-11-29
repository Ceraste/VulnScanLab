"""请求变异辅助：按参数位置构造 overrides，供各插件复用。"""
from __future__ import annotations

from typing import Any, Dict, Optional

from .models import ParamLocation, ParameterRef, RequestTemplate


def values_of(template: RequestTemplate, location: ParamLocation) -> Dict[str, str]:
    return {p.name: p.original_value for p in template.parameters if p.location == location}


def build_overrides(template: RequestTemplate, param: ParameterRef, payload: str) -> Dict[str, Any]:
    """只变异一个输入点，其他字段保持原值。"""
    location = param.location
    if location == ParamLocation.QUERY:
        params = values_of(template, ParamLocation.QUERY)
        params[param.name] = payload
        return {"params": params}
    if location == ParamLocation.FORM:
        if template.method.upper() == "GET":
            params = values_of(template, ParamLocation.FORM)
            params[param.name] = payload
            return {"params": params}
        data = values_of(template, ParamLocation.FORM)
        data[param.name] = payload
        return {"data": data, "content": None, "raw_body": None}
    if location == ParamLocation.JSON:
        # JSON 参数暂只在显式模板中支持：通过 body 文本替换实现
        return {"content": _replace_in_body(template.body, param.name, payload),
                "content_type": "application/json"}
    if location == ParamLocation.HEADER:
        headers = {param.name: payload}
        return {"headers": headers}
    return {}


def _replace_in_body(body: str, name: str, payload: str) -> bytes:
    import re
    pattern = re.compile(r'("%s"\s*:\s*")([^"]*)(")' % re.escape(name))
    replaced = pattern.sub(lambda m: m.group(1) + payload.replace('"', '\\"') + m.group(3), body or "")
    return replaced.encode("utf-8")


def strip_echo(text: str, payload: str, placeholder: str = "<INJ>") -> str:
    """去掉测试输入在响应中的回显，避免把输入自身差异误判为查询差异。

    响应里的回显可能是 HTML 实体编码后的形式（`>` → `&gt;`），
    所以除原样替换外，还要替换转义后的变体，否则 `1 AND 3>2` 这类
    payload 的回显会残留，拉低“真条件是否回到基线”的相似度。
    """
    import html as _html

    if not text or not payload:
        return text
    variants = {payload, _html.escape(payload), _html.escape(payload, quote=True)}
    for variant in sorted(variants, key=len, reverse=True):
        if variant:
            text = text.replace(variant, placeholder)
    return text
