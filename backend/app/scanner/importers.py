"""接口文档导入：OpenAPI(Swagger) 与 HAR → 请求模板。

前后端分离应用的入口往往不在 HTML 里，把接口文档或浏览器抓包一键转成
`RequestTemplate` 字典，可直接用于创建任务（`request_templates` 字段）。
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .mutate import iter_json_scalar_paths

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


def _example_from_schema(schema: Any) -> Any:
    if not isinstance(schema, dict):
        return "a"
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]
    if schema.get("type") == "object" or "properties" in schema:
        return {k: _example_from_schema(v) for k, v in (schema.get("properties") or {}).items()}
    if schema.get("type") == "array":
        return [_example_from_schema(schema.get("items") or {})]
    mapping = {"integer": 1, "number": 1.5, "boolean": True, "string": "a"}
    return mapping.get(schema.get("type"), "a")


def _param_value(param: Dict[str, Any], fallback: Any = "1") -> Any:
    if "example" in param:
        return param["example"]
    schema = param.get("schema") or {}
    if isinstance(schema, dict):
        if "example" in schema:
            return schema["example"]
        if "default" in schema:
            return schema["default"]
        if "enum" in schema and schema["enum"]:
            return schema["enum"][0]
    return fallback


def _json_params(body: str) -> List[Dict[str, str]]:
    try:
        data = json.loads(body)
    except ValueError:
        return []
    return [{"name": path, "location": "json", "original_value": str(value)}
            for path, value in iter_json_scalar_paths(data) if path]


def from_openapi(spec: Dict[str, Any], base_url: str = "") -> List[Dict[str, Any]]:
    """把 OpenAPI 3.x 文档转成请求模板字典列表。"""
    servers = spec.get("servers") or []
    base = base_url or (str(servers[0].get("url") or "") if servers else "")
    templates: List[Dict[str, Any]] = []

    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        shared_params = item.get("parameters") or []
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params = list(shared_params) + list(op.get("parameters") or [])
            path_value = path
            query: Dict[str, str] = {}
            headers: Dict[str, str] = {}
            for param in params:
                if not isinstance(param, dict):
                    continue
                where = str(param.get("in") or "")
                name = str(param.get("name") or "")
                if not name:
                    continue
                value = _param_value(param)
                if where == "path":
                    path_value = path_value.replace("{" + name + "}", str(value))
                elif where == "query":
                    query[name] = str(value)
                elif where == "header" and name.lower() not in ("authorization", "cookie"):
                    headers[name] = str(value)

            body = ""
            content_type = ""
            request_body = op.get("requestBody") or {}
            content = (request_body.get("content") or {}) if isinstance(request_body, dict) else {}
            for ctype in ("application/json", "application/x-www-form-urlencoded"):
                if ctype in content:
                    media = content[ctype] or {}
                    if "example" in media:
                        example = media["example"]
                    else:
                        example = _example_from_schema(media.get("schema") or {})
                    if ctype == "application/json":
                        body = json.dumps(example, ensure_ascii=False)
                    else:
                        body = urlencode({k: v for k, v in (example or {}).items()})
                    content_type = ctype
                    break

            url = urljoin(base.rstrip("/") + "/", path_value.lstrip("/")) if base else path_value
            if query:
                parsed = urlsplit(url)
                merged = parse_qsl(parsed.query, keep_blank_values=True)
                merged.extend(query.items())
                url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                  urlencode(merged), ""))

            parameters: List[Dict[str, str]] = [
                {"name": k, "location": "query", "original_value": v}
                for k, v in query.items()
            ]
            if body:
                if content_type == "application/json":
                    parameters.extend(_json_params(body))
                else:
                    parameters.extend(
                        {"name": k, "location": "form", "original_value": v}
                        for k, v in parse_qsl(body, keep_blank_values=True)
                    )

            templates.append({
                "method": method.upper(),
                "url": url,
                "headers": {**headers, **({"Content-Type": content_type} if content_type else {})},
                "body": body,
                "content_type": content_type,
                "parameters": parameters,
                "_summary": str(op.get("summary") or op.get("operationId") or path_value),
            })
    return templates


def from_har(har: Dict[str, Any], base_url: str = "") -> List[Dict[str, Any]]:
    """把 HAR（浏览器导出）转成请求模板字典列表。"""
    log = (har or {}).get("log") or {}
    entries = log.get("entries") or []
    templates: List[Dict[str, Any]] = []

    for entry in entries:
        request = (entry or {}).get("request") or {}
        method = str(request.get("method") or "GET").upper()
        url = str(request.get("url") or "")
        if not url:
            continue
        raw_headers = {str(h.get("name")): str(h.get("value"))
                       for h in (request.get("headers") or []) if isinstance(h, dict)}
        keep = {k: v for k, v in raw_headers.items()
                if k.lower() in ("content-type", "accept", "x-requested-with")
                or k.lower().startswith("x-")}
        post = request.get("postData") or {}
        body = str(post.get("text") or "")
        content_type = str(post.get("mimeType") or keep.get("Content-Type")
                           or keep.get("content-type") or "")

        parameters: List[Dict[str, str]] = []
        parsed = urlsplit(url)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            parameters.append({"name": k, "location": "query", "original_value": v})
        if body:
            if "json" in content_type.lower():
                parameters.extend(_json_params(body))
            elif "x-www-form-urlencoded" in content_type.lower():
                parameters.extend(
                    {"name": k, "location": "form", "original_value": v}
                    for k, v in parse_qsl(body, keep_blank_values=True)
                )

        templates.append({
            "method": method,
            "url": url,
            "headers": keep,
            "body": body,
            "content_type": content_type,
            "parameters": parameters,
            "_summary": f"HAR {method} {parsed.path or '/'}",
        })
    return templates