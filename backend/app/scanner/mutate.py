"""请求变异辅助：按参数位置构造 overrides，供各插件复用。"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union

from .models import ParamLocation, ParameterRef, RequestTemplate

_INDEX_RE = re.compile(r"\[(\d+)\]")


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
        # 写操作表单里空着的必填兄弟字段（例如正文 textarea）会让服务端
        # 静默丢弃整次提交，探测请求等于没发出去。填入无意义占位值，
        # 保证“只变异一个点”的同时请求本身是合法的。
        for key, value in list(data.items()):
            if key != param.name and (value is None or str(value).strip() == ""):
                data[key] = "vulnscan"
        return {"data": data, "content": None, "raw_body": None}
    if location == ParamLocation.JSON:
        return _json_overrides(template, param, payload)
    if location == ParamLocation.HEADER:
        return {"headers": {param.name: payload}}
    return {}


# ---------------------------------------------------------------- JSON 变异
def _parse_path(path: str) -> List[Union[str, int]]:
    """把 `a.b[0].c` 解析成 ['a','b',0,'c']。"""
    tokens: List[Union[str, int]] = []
    for piece in (path or "").split("."):
        if not piece:
            continue
        # 处理 key[0][1] 形式
        base = piece
        indexes: List[int] = []
        for m in _INDEX_RE.finditer(piece):
            indexes.append(int(m.group(1)))
        if indexes:
            base = piece.split("[")[0]
        if base:
            tokens.append(base)
        tokens.extend(indexes)
    return tokens


def set_json_path(obj: Any, path: str, value: Any) -> bool:
    """在解析后的 JSON 对象里就地写入；路径不存在时返回 False。"""
    tokens = _parse_path(path)
    if not tokens:
        return False
    cur = obj
    for i, token in enumerate(tokens[:-1]):
        if isinstance(token, int):
            if not isinstance(cur, list) or token >= len(cur):
                return False
            cur = cur[token]
        else:
            if not isinstance(cur, dict) or token not in cur:
                return False
            cur = cur[token]
    last = tokens[-1]
    if isinstance(last, int):
        if not isinstance(cur, list) or last >= len(cur):
            return False
        cur[last] = _coerce(cur[last], value)
        return True
    if not isinstance(cur, dict) or last not in cur:
        return False
    cur[last] = _coerce(cur[last], value)
    return True


def _coerce(original: Any, payload: str) -> Any:
    """尽量保留原始字段类型：数字类型的字段收到纯数字 payload 时仍写数字。"""
    if isinstance(original, bool):
        return payload.lower() in ("true", "1", "yes")
    if isinstance(original, int) and re.fullmatch(r"-?\d+", payload or ""):
        return int(payload)
    if isinstance(original, float):
        try:
            return float(payload)
        except ValueError:
            return payload
    return payload


def _json_overrides(template: RequestTemplate, param: ParameterRef, payload: str) -> Dict[str, Any]:
    body = template.body or ""
    content_type = template.content_type or "application/json"
    try:
        data = json.loads(body) if body.strip() else {}
    except ValueError:
        # 非严格 JSON（例如带注释/模板变量）：退回文本替换
        return {"content": _replace_in_body(body, param.name, payload),
                "content_type": content_type}

    if not isinstance(data, (dict, list)):
        return {"content": body.encode("utf-8"), "content_type": content_type}

    if set_json_path(data, param.name, payload):
        return {
            "content": json.dumps(data, ensure_ascii=False).encode("utf-8"),
            "content_type": "application/json",
        }
    # 路径不存在（模板与实际报文不一致）：退回文本替换
    return {"content": _replace_in_body(body, param.name, payload),
            "content_type": content_type}


def _replace_in_body(body: str, name: str, payload: str) -> bytes:
    pattern = re.compile(r'("%s"\s*:\s*")([^"]*)(")' % re.escape(name))
    replaced = pattern.sub(lambda m: m.group(1) + payload.replace('"', '\\"') + m.group(3), body or "")
    return replaced.encode("utf-8")


def iter_json_scalar_paths(obj: Any, prefix: str = "") -> Iterator[Tuple[str, Any]]:
    """枚举 JSON 中所有标量字段的路径与值，用于把报文拆成输入点。"""
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            yield from iter_json_scalar_paths(value, path)
    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            yield from iter_json_scalar_paths(value, path)
    else:
        yield prefix, obj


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