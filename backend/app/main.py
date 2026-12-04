"""FastAPI 应用入口。

启动：uvicorn app.main:app --reload --port 8000
前端静态资源：backend/app/static（构建后的 Vue 应用）与 /reports 报告目录。
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .api.routes import router
from .config import DATA_DIR, REPORT_DIR
from .db import init_db
from .schemas import HealthOut

APP_VERSION = "0.1.0"
STATIC_DIR = Path(__file__).resolve().parent / "static"
FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"

app = FastAPI(
    title="VulnScanLab",
    description="基于插件化架构的 Web 常见漏洞扫描系统（授权研究用）",
    version=APP_VERSION,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8000", "http://127.0.0.1:8000",
                   "http://localhost:8010", "http://127.0.0.1:8010",
                   "http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api")

# 可选访问令牌：设置环境变量 VULNSCAN_API_TOKEN 后，除健康检查外的 /api 请求都要带
# X-API-Token 头。默认不开启，适合本机单用户使用。
API_TOKEN = os.environ.get("VULNSCAN_API_TOKEN", "")


@app.middleware("http")
async def _token_guard(request, call_next):
    guarded = request.url.path.startswith("/api") or request.url.path.startswith("/reports")
    if API_TOKEN and guarded and request.url.path != "/api/health":
        if request.headers.get("x-api-token") != API_TOKEN:
            return JSONResponse({"detail": "invalid api token"}, status_code=401)
    return await call_next(request)


@app.on_event("startup")
def _startup() -> None:
    init_db()


def _browser_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
        return True
    except Exception:
        return False


@app.get("/api/health", response_model=HealthOut)
def health() -> HealthOut:
    return HealthOut(status="ok", version=APP_VERSION,
                     browser_available=_browser_available(),
                     auth_required=bool(API_TOKEN))


@app.get("/", response_class=PlainTextResponse, include_in_schema=False)
def root() -> PlainTextResponse:
    return PlainTextResponse(
        "VulnScanLab API is running.\n"
        "- 前端: http://127.0.0.1:5173 (开发) 或 /app/ (构建后)\n"
        "- API 文档: /docs\n"
        "- Worker: python -m app.worker\n"
    )


# 报告文件下载（生成后的 HTML）
app.mount("/reports", StaticFiles(directory=str(REPORT_DIR), check_dir=False), name="reports")

# 前端构建产物：SPA 需要路由回退（/app/targets 这类子路由要回 index.html）
@app.get("/app", include_in_schema=False)
@app.get("/app/{full_path:path}", include_in_schema=False)
def _serve_frontend(full_path: str = ""):
    root = (FRONTEND_DIST if FRONTEND_DIST.exists() else STATIC_DIR).resolve()
    if not root.exists():
        return PlainTextResponse("frontend not built", status_code=404)
    if full_path:
        candidate = (root / full_path).resolve()
        if root in candidate.parents and candidate.is_file():
            return FileResponse(str(candidate))
    index = root / "index.html"
    if index.is_file():
        return FileResponse(str(index))
    return PlainTextResponse("frontend not built", status_code=404)