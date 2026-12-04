"""全局配置：路径、数据库 URL、扫描默认限制。"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict

BASE_DIR = Path(__file__).resolve().parent.parent  # backend/
PROJECT_DIR = BASE_DIR.parent                      # vuln-system/
DATA_DIR = Path(os.environ.get("VULNSCAN_DATA_DIR", PROJECT_DIR / "storage"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "scanner.db"
DATABASE_URL = os.environ.get("VULNSCAN_DB_URL", "sqlite:///" + str(DB_PATH).replace("\\", "/"))

REPORT_DIR = DATA_DIR / "reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# 第一周默认限制，可在创建任务时覆盖（见 md 第 4.2 节）
DEFAULT_LIMITS: Dict[str, Any] = {
    "max_concurrency_per_target": 2,     # 单目标 HTTP 并发
    "rate_per_second": 2.0,              # 每秒最多请求数
    "crawl_depth": 2,
    "crawl_max_pages": 30,
    "connect_timeout": 5.0,
    "read_timeout": 10.0,
    "baseline_samples": 3,
    "boolean_pairs": 2,                  # 至少 2 组不同条件的真/假对照
    "request_budget": 500,               # 每任务总请求预算
    "browser_contexts": 1,
    "browser_timeout_ms": 15000,
    "max_params_per_page": 20,
    "max_probes_per_point": 12,
    "max_retries": 2,                  # 瞬时网络错误 / 429 的重试次数
    "retry_backoff": 0.6,              # 指数退避基数（秒）
    "max_consecutive_failures": 5,     # 连续失败多少个输入点后提前终止
    "allow_stateful": False,           # 是否允许探测写操作（默认禁止）
    "allowed_stateful_paths": [],      # 写操作路径白名单（前缀匹配）
    "proxy": "",                       # 显式代理，不读取系统代理
    "login": None,                     # 自动登录配置，见 scanner/auth.py
    "ssrf_wait_seconds": 3.0,          # SSRF 探测等待回调的时间
    "upload": None,                    # 文件上传策略配置
    "csrf": None,                      # CSRF 检测配置
}

# 浏览器验证可选开关（无 Chromium 时自动降级为“反射线索”）
BROWSER_ENABLED = os.environ.get("VULNSCAN_BROWSER", "1") not in ("0", "false", "False")
