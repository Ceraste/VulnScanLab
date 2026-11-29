"""pytest 配置：把 backend 加入 sys.path，使用临时数据库，启动本地靶场。"""
from __future__ import annotations

import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

# 测试使用独立数据目录，避免污染开发数据
_TMP = Path(tempfile.mkdtemp(prefix="vulnscan-test-"))
os.environ["VULNSCAN_DATA_DIR"] = str(_TMP)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def lab_server():
    """在随机端口启动本地靶场（lab.app），返回 base URL。"""
    import uvicorn
    from lab.app import app as lab_app

    port = _free_port()
    config = uvicorn.Config(lab_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    import httpx
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            if httpx.get(base + "/", timeout=1).status_code == 200:
                break
        except Exception:
            time.sleep(0.2)
    else:
        raise RuntimeError("lab server did not start")
    yield base
    server.should_exit = True
    thread.join(timeout=5)