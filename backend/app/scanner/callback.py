"""受控回调服务：用于 SSRF 等“目标主动访问外部地址”的验证。

设计：
- 只监听回环地址（默认 127.0.0.1:0 随机端口），不对外暴露；
- 每个探测使用独立 token，回调按 token 归属，避免互相污染；
- 记录时间、路径、来源地址与关键请求头，作为证据；
- 远程目标无法访问回环地址时，调用方应改用可公网访问的 `callback_base`。

注意：本服务只记录“有没有人来访问”，不做任何转发或攻击行为。
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


@dataclass
class CallbackEvent:
    token: str
    path: str
    method: str
    client: str
    headers: Dict[str, str] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def summary(self) -> Dict[str, Any]:
        return {
            "token": self.token,
            "path": self.path,
            "method": self.method,
            "client": self.client,
            "user_agent": self.headers.get("user-agent", ""),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
        }


def is_loopback_url(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host in LOOPBACK_HOSTS


class _Handler(BaseHTTPRequestHandler):
    server_version = "VulnScanCallback/1.0"

    def _record(self) -> None:
        store: Dict[str, List[CallbackEvent]] = getattr(self.server, "store", {})
        lock: threading.Lock = getattr(self.server, "store_lock")
        parts = urlsplit(self.path)
        token = ""
        if parts.path.startswith("/c/"):
            token = parts.path[3:].split("/")[0]
        else:
            for piece in parts.query.split("&"):
                if piece.startswith("t="):
                    token = piece[2:]
                    break
        if not token:
            token = "unknown"
        event = CallbackEvent(
            token=token,
            path=self.path,
            method=self.command,
            client=self.client_address[0] if self.client_address else "",
            headers={k.lower(): v for k, v in self.headers.items()},
        )
        with lock:
            store.setdefault(token, []).append(event)

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length") or 0)
        if length:
            try:
                self.rfile.read(min(length, 4096))
            except Exception:
                pass
        self._record()
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return  # 静默，避免污染 Worker 日志


class CallbackServer:
    """线程化回调服务，任务结束后调用 stop()。"""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._server = ThreadingHTTPServer((host, port), _Handler)
        self._server.store = {}
        self._server.store_lock = threading.Lock()
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def url_base(self) -> str:
        host = self._server.server_address[0]
        return f"http://{host}:{self.port}"

    def token_url(self, token: str, suffix: str = "") -> str:
        return f"{self.url_base}/c/{token}{suffix}"

    def events(self, token: str) -> List[CallbackEvent]:
        with self._server.store_lock:
            return list(self._server.store.get(token, []))

    def wait_for(self, token: str, timeout: float = 3.0, interval: float = 0.2) -> List[CallbackEvent]:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            hits = self.events(token)
            if hits or time.monotonic() >= deadline:
                return hits
            time.sleep(interval)

    def reset(self, token: str) -> None:
        with self._server.store_lock:
            self._server.store.pop(token, None)

    def stop(self) -> None:
        try:
            self._server.shutdown()
        except Exception:
            pass
        try:
            self._server.server_close()
        except Exception:
            pass
        if self._thread.is_alive():
            self._thread.join(timeout=2)

    def __enter__(self) -> "CallbackServer":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()

# ---------------------------------------------------------------- OOB 抽象
class OOBProvider:
    """带外回调提供方：本地回环服务或可公网访问的反连平台。"""

    verifiable: bool = True

    def url_for(self, token: str, suffix: str = "") -> str:  # pragma: no cover - 接口
        raise NotImplementedError

    def wait_for(self, token: str, timeout: float = 3.0) -> List[CallbackEvent]:  # pragma: no cover
        raise NotImplementedError

    def close(self) -> None:
        return


class LocalOOBProvider(OOBProvider):
    """内置回环回调服务，仅对本地/回环目标有效。"""

    def __init__(self, server: Optional[CallbackServer] = None) -> None:
        self.server = server or CallbackServer()
        self._owns = server is None
        self.verifiable = True

    def url_for(self, token: str, suffix: str = "") -> str:
        return self.server.token_url(token, suffix)

    def wait_for(self, token: str, timeout: float = 3.0) -> List[CallbackEvent]:
        return self.server.wait_for(token, timeout=timeout)

    def close(self) -> None:
        if self._owns:
            self.server.stop()


class RemoteOOBProvider(OOBProvider):
    """外部反连平台：提供 base_url 构造回调地址，poll_url 拉取命中记录。

    轮询接口约定（任选其一）：
    - 返回 {"hits": [{"token": ..., "client": ..., "path": ..., "user_agent": ...}]}
    - 返回 [{"token": ...}, ...]
    调用方可在 poll_url 中使用 {token} 占位符，否则自动追加 `?token=...`。
    """

    def __init__(self, base_url: str, poll_url: str = "",
                 headers: Optional[Dict[str, str]] = None, timeout: float = 5.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.poll_url = poll_url or ""
        self.headers = dict(headers or {})
        self.timeout = timeout
        self.verifiable = bool(self.poll_url)

    def url_for(self, token: str, suffix: str = "") -> str:
        return f"{self.base_url}/c/{token}{suffix}"

    def wait_for(self, token: str, timeout: float = 3.0) -> List[CallbackEvent]:
        if not self.poll_url:
            return []
        import httpx

        url = (self.poll_url.replace("{token}", token)
               if "{token}" in self.poll_url else
               self.poll_url + ("&" if "?" in self.poll_url else "?") + "token=" + token)
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                resp = httpx.get(url, headers=self.headers, timeout=self.timeout,
                                 trust_env=False, verify=False)
                if resp.status_code == 200:
                    data = resp.json()
                    items = data.get("hits") if isinstance(data, dict) else data
                    events = []
                    for item in items or []:
                        if not isinstance(item, dict):
                            continue
                        if item.get("token") not in (None, token):
                            continue
                        events.append(CallbackEvent(
                            token=token,
                            path=str(item.get("path") or ""),
                            method=str(item.get("method") or "GET"),
                            client=str(item.get("client") or item.get("remote_addr") or ""),
                            headers={"user-agent": str(item.get("user_agent") or "")},
                        ))
                    if events:
                        return events
            except Exception:
                pass
            if time.monotonic() >= deadline:
                return []
            time.sleep(0.3)


def build_oob_provider(config: Optional[Dict[str, Any]],
                       local_server: Optional[CallbackServer] = None) -> Optional[OOBProvider]:
    """按任务配置选择回调提供方：优先外部反连平台，否则用本地服务。"""
    cfg = dict(config or {})
    base_url = str(cfg.get("base_url") or "")
    if base_url:
        return RemoteOOBProvider(
            base_url,
            poll_url=str(cfg.get("poll_url") or ""),
            headers={str(k): str(v) for k, v in (cfg.get("headers") or {}).items()},
        )
    if cfg.get("provider") == "remote":
        return None
    return LocalOOBProvider(local_server)
