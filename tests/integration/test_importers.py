"""接口文档导入测试：OpenAPI / HAR → 请求模板。"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.scanner.importers import from_har, from_openapi

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "demo", "version": "1"},
    "servers": [{"url": "https://api.example.test"}],
    "paths": {
        "/users/{id}": {
            "get": {
                "summary": "get user",
                "parameters": [
                    {"in": "path", "name": "id", "schema": {"type": "integer", "example": 7}},
                    {"in": "query", "name": "expand", "schema": {"type": "string", "default": "profile"}},
                ],
            }
        },
        "/users": {
            "post": {
                "summary": "create user",
                "parameters": [{"in": "query", "name": "dry_run", "schema": {"type": "boolean"}}],
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string", "example": "alice"},
                                    "filter": {
                                        "type": "object",
                                        "properties": {"keyword": {"type": "string", "example": "kw"}},
                                    },
                                },
                            }
                        }
                    }
                },
            }
        },
    },
}

HAR = {
    "log": {
        "entries": [
            {
                "request": {
                    "method": "GET",
                    "url": "https://api.example.test/items?id=1&page=2",
                    "headers": [{"name": "Accept", "value": "application/json"}],
                }
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://api.example.test/items",
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "postData": {"mimeType": "application/json",
                                 "text": json.dumps({"name": "x", "nested": {"id": 3}})},
                }
            },
        ]
    }
}


def test_from_openapi_builds_templates():
    templates = from_openapi(SPEC)
    assert len(templates) == 2
    get_tpl = next(t for t in templates if t["method"] == "GET")
    assert get_tpl["url"] == "https://api.example.test/users/7?expand=profile"
    names = {p["name"] for p in get_tpl["parameters"]}
    assert names == {"expand"}

    post_tpl = next(t for t in templates if t["method"] == "POST")
    assert post_tpl["content_type"] == "application/json"
    body = json.loads(post_tpl["body"])
    assert body["name"] == "alice" and body["filter"]["keyword"] == "kw"
    json_names = {p["name"] for p in post_tpl["parameters"] if p["location"] == "json"}
    assert {"name", "filter.keyword"} <= json_names, json_names
    assert any(p["name"] == "dry_run" for p in post_tpl["parameters"])


def test_from_har_builds_templates():
    templates = from_har(HAR)
    assert len(templates) == 2
    get_tpl = templates[0]
    names = {p["name"] for p in get_tpl["parameters"]}
    assert {"id", "page"} <= names
    post_tpl = templates[1]
    assert post_tpl["content_type"] == "application/json"
    json_names = {p["name"] for p in post_tpl["parameters"]}
    assert {"name", "nested.id"} <= json_names, json_names


@pytest.fixture(scope="module")
def api_client():
    from app.db import init_db
    from app.main import app

    init_db()
    with TestClient(app) as client:
        yield client


def test_import_endpoints(api_client):
    resp = api_client.post("/api/import/openapi", json=SPEC,
                           params={"base_url": "http://127.0.0.1:5000"})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["count"] == 2
    assert data["templates"][0]["url"].startswith("http://127.0.0.1:5000/")

    resp = api_client.post("/api/import/har", json=HAR)
    assert resp.status_code == 200
    assert resp.json()["count"] == 2