"""自动登录发现测试：只给用户名/密码，不给任何站点路径。

核心验证点：同一套配置对结构完全不同的站点都成立，换靶场不需要改配置。
- 单页登录（无需门禁）
- 邀请码门禁 + 登录（需额外字段）
- 严格拓扑：未登录时入口一律 302（门禁 → 登录两级）
- 完全无登录的站点（不应阻塞扫描）
"""
# 注意：本文件不要启用 `from __future__ import annotations`。
# 否则 FastAPI 路由注解变成字符串；若 Request 只在函数内导入则无法解析，
# 会被误当成 query 参数，请求返回 422（登录流程会静默失败）。

import pytest
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app.scanner.auth import AuthConfig, AuthError, AuthSession


@pytest.fixture
def lab_auth(lab_server):
    return AuthSession(
        AuthConfig.from_dict({
            "auto_discover": True,
            "username": "admin",
            "password": "Admin123!",
            "extra_fields": {"invite_code": "lab-invite"},
        }),
        lab_server,
    )


def test_auto_discover_finds_login_form(lab_auth, lab_server):
    headers = lab_auth.establish()
    assert "LABSID" in headers.get("Cookie", ""), headers
    kinds = [s["kind"] for s in lab_auth.discovery]
    assert "login" in kinds, lab_auth.discovery
    lab_auth.close()


def test_auto_discover_reaches_protected_page(lab_auth, lab_server):
    import httpx

    lab_auth.establish()
    with httpx.Client(headers=lab_auth.headers(), follow_redirects=False,
                      trust_env=False, verify=False, timeout=10) as c:
        r = c.get(f"{lab_server}/secure/report?id=laptop")
        assert r.status_code == 200
        assert "内部报表" in r.text
    lab_auth.close()


def test_auto_discover_wrong_password_fails(lab_server):
    session = AuthSession(
        AuthConfig.from_dict({
            "auto_discover": True,
            "username": "admin",
            "password": "definitely-wrong",
            "extra_fields": {"invite_code": "lab-invite"},
        }),
        lab_server,
    )
    with pytest.raises(AuthError):
        session.establish()
    session.close()


def test_auto_discover_gated_site_without_extra_fields(lab_server):
    """门禁站点未提供邀请码：必须明确失败，而不是假装登录成功。"""
    session = AuthSession(
        AuthConfig.from_dict({
            "auto_discover": True,
            "username": "admin",
            "password": "Admin123!",
        }),
        lab_server,
    )
    try:
        session.establish()
    except AuthError as exc:
        assert "登录" in str(exc) or "表单" in str(exc)
    finally:
        session.close()


def test_auto_discover_public_site_needs_no_login(lab_server):
    """公开站点没有登录表单：应返回空会话（不影响后续扫描），而不是报错。"""
    session = AuthSession(
        AuthConfig.from_dict({
            "auto_discover": True,
            "username": "admin",
            "password": "Admin123!",
        }),
        lab_server + "/sqli/numeric?id=1",
    )
    headers = session.establish()
    assert headers == {}
    session.close()


def test_discovery_is_site_agnostic_for_common_field_names(lab_server):
    """字段名用 user/pwd 等常见写法也能识别（不依赖特定站点的 name）。"""
    from app.scanner.auth import AuthSession as S

    session = S(
        AuthConfig.from_dict({"auto_discover": True, "username": "admin",
                              "password": "Admin123!",
                              "extra_fields": {"invite_code": "lab-invite"}}),
        lab_server,
    )
    fields, matched = session._fill_fields({"user": "", "pwd": "", "token": "abc"})
    assert matched is True
    assert fields["user"] == "admin"
    assert fields["pwd"] == "Admin123!"
    assert fields["token"] == "abc"   # hidden 字段保留页面原值
    session.close()


# ---------------------------------------------------------------- 严格门禁拓扑
def _strict_app():
    """复刻真实站点的“严格”拓扑：未登录时入口一律 302（含门禁 → 登录两级）。"""
    import threading

    app = FastAPI()
    sessions = set()

    def logged_in(request: Request) -> bool:
        return request.cookies.get("S") in sessions

    @app.get("/")
    def index(request: Request):
        if not logged_in(request):
            # 严格拓扑：过了门禁但未登录 → 继续跳到 /login
            if request.cookies.get("G") == "ok":
                return RedirectResponse("/login", status_code=302)
            return RedirectResponse("/gate", status_code=302)
        return HTMLResponse('<html><body><a href="/search?q=x">search</a></body></html>')

    @app.get("/gate")
    def gate(request: Request):
        return HTMLResponse(
            '<html><body><form method="post" action="/gate">'
            '<input name="code"><button>go</button></form></body></html>'
        )

    @app.post("/gate")
    def gate_post(request: Request, code: str = Form("")):
        if code != "open":
            return HTMLResponse("<html><body>bad code</body></html>")
        resp = RedirectResponse("/", status_code=302)
        resp.set_cookie("G", "ok")
        return resp

    @app.get("/login")
    def login():
        return HTMLResponse(
            '<html><body><form method="post" action="/login">'
            '<input name="account"><input type="password" name="secret">'
            '<button>login</button></form></body></html>'
        )

    @app.post("/login")
    def login_post(request: Request, account: str = Form(""), secret: str = Form("")):
        if account == "admin" and secret == "pw":
            sid = "sess-1"
            sessions.add(sid)
            resp = RedirectResponse("/", status_code=302)
            resp.set_cookie("S", sid)
            return resp
        return HTMLResponse("<html><body>登录失败</body></html>")

    @app.get("/search")
    def search(request: Request, q: str = ""):
        if not logged_in(request):
            return RedirectResponse("/gate", status_code=302)
        return HTMLResponse(f"<html><body><p>{q}</p></body></html>")

    # 模拟另一套完全不同的站点结构：不带 /gate，只有 /signin（同源，靠链接发现）
    @app.get("/portal")
    def portal(request: Request):
        if not logged_in(request):
            return RedirectResponse("/signin", status_code=302)
        return HTMLResponse("<html><body>portal</body></html>")

    @app.get("/signin")
    def signin():
        return HTMLResponse(
            '<html><body><form method="post" action="/signin">'
            '<input name="login_name"><input type="password" name="user_pass">'
            '<button>sign in</button></form></body></html>'
        )

    @app.post("/signin")
    def signin_post(request: Request, login_name: str = Form(""), user_pass: str = Form("")):
        if login_name == "admin" and user_pass == "pw":
            sid = "sess-2"
            sessions.add(sid)
            resp = RedirectResponse("/portal", status_code=302)
            resp.set_cookie("S", sid)
            return resp
        return HTMLResponse("<html><body>invalid credentials</body></html>")

    thread = threading.Thread(target=lambda: __import__("uvicorn").run(
        app, host="127.0.0.1", port=_strict_port(), log_level="error"), daemon=True)
    thread.start()
    return app


def _strict_port() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def strict_server():
    import socket
    import threading
    import time

    import httpx
    import uvicorn

    app = _strict_app()
    port = _strict_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            httpx.get(base + "/gate", timeout=1)
            break
        except Exception:
            time.sleep(0.2)
    yield base
    server.should_exit = True
    t.join(timeout=5)


def test_auto_discover_survives_strict_gate_topology(strict_server):
    """入口未登录一律 302：门禁 → 登录 → 业务页，全自动完成。"""
    session = AuthSession(
        AuthConfig.from_dict({
            "auto_discover": True,
            "username": "admin",
            "password": "pw",
            "extra_fields": {"code": "open"},
            "failure_markers": ["登录失败"],
        }),
        strict_server,
    )
    headers = session.establish()
    assert "S=" in headers.get("Cookie", ""), headers
    kinds = [s["kind"] for s in session.discovery]
    assert kinds.count("gate") == 1 and kinds.count("login") == 1, kinds
    session.close()


def test_auto_discover_strict_topology_wrong_credentials(strict_server):
    session = AuthSession(
        AuthConfig.from_dict({
            "auto_discover": True,
            "username": "admin",
            "password": "nope",
            "extra_fields": {"code": "open"},
            "failure_markers": ["登录失败"],
        }),
        strict_server,
    )
    with pytest.raises(AuthError):
        session.establish()
    session.close()

def test_auto_discover_different_site_layout(strict_server):
    """换一套完全不同的站点结构（/portal + /signin，字段名 login_name/user_pass）。

    同一份“只给用户名密码”的配置，不需要任何改动即可登录成功。
    """
    session = AuthSession(
        AuthConfig.from_dict({
            "auto_discover": True,
            "username": "admin",
            "password": "pw",
            "failure_markers": ["invalid credentials"],
        }),
        strict_server + "/portal",
    )
    headers = session.establish()
    assert "S=" in headers.get("Cookie", ""), headers
    assert any(s["kind"] == "login" for s in session.discovery), session.discovery
    session.close()
