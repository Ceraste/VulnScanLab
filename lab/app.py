"""本地测试靶场：SQL 注入 / 反射型 XSS 正反例。

设计与该校代码只用于授权测试，固定测试数据，提供“有问题 / 已修复”对应页面。

运行：python -m uvicorn lab.app:app --port 5000
（工作目录为项目根目录）
"""
from __future__ import annotations

import html
import httpx
import json
import os
import random
import re
import sqlite3
import string
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import (FileResponse, HTMLResponse, JSONResponse,
                               PlainTextResponse, RedirectResponse)

BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "lab.db"

app = FastAPI(title="VulnScanLab Test Range")

# ------------------------------------------------------------------ 会话/门禁
# 用于测试“自动登录 + 会话失效刷新 + 重定向到登录页”三类健壮性逻辑。
_GATE_CODE = os.environ.get("LAB_GATE_CODE", "lab-invite")
_USERS = {"admin": "Admin123!", "staff": "Staff123!"}
_SESSIONS: dict = {}
_gate_tokens: set = set()


def _new_token(n: int = 24) -> str:
    return "".join(random.choices(string.ascii_letters + string.digits, k=n))


def _current_user(request: Request) -> Optional[str]:
    sid = request.cookies.get("LABSID", "")
    return _SESSIONS.get(sid)


def _require_login(request: Request):
    """返回 None 表示已登录，否则返回重定向响应。"""
    from fastapi.responses import RedirectResponse

    if _current_user(request) is None:
        return RedirectResponse("/gate?next=" + request.url.path, status_code=302)
    return None


# ------------------------------------------------------------------ 数据
SEED_ITEMS = [
    (1, "laptop", 1200.00),
    (2, "keyboard", 89.00),
    (3, "monitor", 320.00),
    (4, "mouse", 25.00),
    (5, "headphone", 149.00),
]


def _conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_lab_db() -> None:
    conn = _conn()
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT, price REAL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)"
        )
        if conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 0:
            conn.executemany("INSERT INTO items VALUES (?,?,?)", SEED_ITEMS)
            conn.executemany(
                "INSERT INTO users VALUES (?,?,?)",
                [(1, "alice", "admin"), (2, "bob", "user"), (3, "carol", "user")],
            )
        conn.commit()
    finally:
        conn.close()


init_lab_db()


def _page(title: str, body: str, extra_head: str = "") -> str:
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>{title}</title>{extra_head}</head>
<body>
<nav><a href="/">首页</a></nav>
<h1>{title}</h1>
{body}
</body></html>"""


def _render_items(rows) -> str:
    if not rows:
        return "<table><thead><tr><th>ID</th><th>名称</th><th>价格</th></tr></thead><tbody>" \
               "<tr><td colspan=\"3\">没有匹配的记录</td></tr></tbody></table>"
    body = "".join(
        f"<tr><td>{r['id']}</td><td>{html.escape(r['name'])}</td><td>{r['price']}</td></tr>"
        for r in rows
    )
    return ("<table><thead><tr><th>ID</th><th>名称</th><th>价格</th></tr></thead>"
            f"<tbody>{body}</tbody></table>")


# ------------------------------------------------------------------ 首页
@app.get("/", response_class=HTMLResponse)
def index() -> str:
    body = """
<h2>SQL 注入</h2>
<ul>
  <li><a href="/sqli/numeric?id=1">SQL-01/02 数字型（有漏洞）</a></li>
  <li><a href="/sqli/numeric_fixed?id=1">SQL-04 数字型（参数化，已修复）</a></li>
  <li><a href="/sqli/string?q=laptop">SQL-03 字符串型（有漏洞）</a></li>
  <li><a href="/sqli/string_fixed?q=laptop">SQL-04 字符串型（参数化，已修复）</a></li>
  <li><a href="/sqli/error500?id=1">SQL-05 与数据库无关的 500</a></li>
  <li><a href="/sqli/noise?q=hello">SQL-06 含随机内容（基线不稳定）</a></li>
</ul>
<h2>反射型 XSS</h2>
<ul>
  <li><a href="/xss/reflect?q=hello">XSS-01 HTML 文本上下文（有漏洞）</a></li>
  <li><a href="/xss/attr?q=hello">XSS-02 双引号属性上下文（有漏洞）</a></li>
  <li><a href="/xss/single?q=hello">XSS-02 单引号属性上下文（有漏洞）</a></li>
  <li><a href="/xss/fixed?q=hello">XSS-03 正确输出编码（已修复）</a></li>
  <li><a href="/xss/json?q=hello">XSS-04 仅 JSON/文本反射</a></li>
  <li><a href="/xss/csp?q=hello">XSS-05 未转义但 CSP 阻止执行</a></li>
  <li><a href="/xss/script?q=hello">XSS-06 原始页面本来有脚本/弹窗</a></li>
</ul>
<h2>表单</h2>
<ul>
  <li><a href="/form/search">GET 搜索表单</a></li>
  <li><a href="/form/comment">POST 留言表单（存储位置无回显，仅作反射）</a></li>
  <li><a href="/form/post_reflect">POST 回显表单（反射型 XSS / 注入）</a></li>
</ul>
<h2>健壮性场景</h2>
<ul>
  <li><a href="/secure/report?id=1">需要登录（未登录会 302 到 /gate）</a></li>
  <li><a href="/unstable/flaky?id=1">间歇性 500（约 30% 失败率）</a></li>
  <li><a href="/unstable/throttle?id=1">前 3 次返回 429，之后正常</a></li>
  <li><a href="/slow/respond?id=1">响应缓慢（1.5 秒）</a></li>
  <li><a href="/xss/unquoted?q=hello">无引号属性上下文（有漏洞）</a></li>
  <li><a href="/xss/href?q=/home">href 属性上下文（javascript: 伪协议）</a></li>
  <li><a href="/xss/inline_script?q=hello">script 块内上下文（有漏洞）</a></li>
  <li><a href="/xss/comment?q=hello">HTML 注释内上下文（有漏洞）</a></li>
</ul>
"""
    return _page("VulnScanLab 测试靶场", body)


# ------------------------------------------------------------------ 登录/门禁
@app.get("/gate", response_class=HTMLResponse)
def gate(next: str = "/") -> str:
    from fastapi.responses import RedirectResponse

    # 已通过门禁则直接放行（避免自动登录流程陷入循环）
    return HTMLResponse(_page("访问验证", f"""
<div class="card">
  <form method="POST" action="/gate">
    <input type="hidden" name="next" value="{html.escape(next)}">
    <label>邀请码</label><input name="invite_code" autocomplete="off">
    <button type="submit">进入</button>
  </form>
</div>"""))


@app.post("/gate")
def gate_post(invite_code: str = Form(""), next: str = Form("/")):
    from fastapi.responses import RedirectResponse, PlainTextResponse

    if invite_code != _GATE_CODE:
        return PlainTextResponse("邀请码错误", status_code=403)
    token = _new_token()
    _gate_tokens.add(token)
    resp = RedirectResponse(url=next or "/", status_code=302)
    resp.set_cookie("LABGATE", token, max_age=3600, httponly=True)
    return resp


@app.get("/login", response_class=HTMLResponse)
def login_page() -> str:
    return HTMLResponse(_page("登录", """
<div class="card">
  <form method="POST" action="/login">
    <label>用户名</label><input name="username" autocomplete="off">
    <label>密码</label><input name="password" type="password">
    <button type="submit">登录</button>
  </form>
</div>"""))


@app.post("/login")
def login_submit(username: str = Form(""), password: str = Form("")):
    from fastapi.responses import HTMLResponse, RedirectResponse

    if _USERS.get(username) != password:
        return HTMLResponse(_page("登录失败", "<p>用户名或密码错误，请重试。</p>"), status_code=200)
    sid = _new_token()
    _SESSIONS[sid] = username
    resp = RedirectResponse(url="/", status_code=302)
    resp.set_cookie("LABSID", sid, max_age=3600, httponly=True)
    return resp


@app.get("/logout")
def logout(request: Request):
    from fastapi.responses import RedirectResponse

    sid = request.cookies.get("LABSID", "")
    _SESSIONS.pop(sid, None)
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie("LABSID")
    return resp


# ------------------------------------------------------------------ 需要登录的输入点
@app.get("/secure/report", response_class=HTMLResponse)
def secure_report(request: Request, id: str = "1"):
    redirect = _require_login(request)
    if redirect:
        return redirect
    # 需要会话的字符串型注入点（用于验证自动登录后的可测性）
    sql = f"SELECT id, name, price FROM items WHERE name LIKE '%{id}%'"
    try:
        conn = _conn()
        try:
            rows = conn.execute(sql).fetchall()
        finally:
            conn.close()
        error = ""
    except Exception as exc:  # noqa: BLE001
        rows = []
        error = str(exc)
    body = f"<p>员工：{_current_user(request)}，参数 id = {html.escape(id)}</p>{_render_items(rows)}"
    if error:
        body += f"<pre>{html.escape(error)}</pre>"
    return _page("内部报表", body)


# ------------------------------------------------------------------ 不稳定场景
_flaky_counter: dict = {}
_throttle_counter: dict = {}


@app.get("/unstable/reset")
def unstable_reset():
    """把不稳定场景的计数器清零（供测试与演示重复使用）。"""
    _flaky_counter.clear()
    _throttle_counter.clear()
    return {"ok": True}


@app.get("/unstable/flaky")
def unstable_flaky(id: str = "1"):
    from fastapi.responses import PlainTextResponse

    # 按 id 计数，便于并发/重复测试互不干扰：每第 3 次失败
    n = _flaky_counter.get(id, 0) + 1
    _flaky_counter[id] = n
    if n % 3 == 0:
        return PlainTextResponse("temporary backend error", status_code=500)
    return HTMLResponse(_page("偶发错误页", f"<p>id = {html.escape(id)} ok</p>"))


@app.get("/unstable/throttle")
def unstable_throttle(id: str = "1"):
    from fastapi.responses import PlainTextResponse

    n = _throttle_counter.get(id, 0) + 1
    _throttle_counter[id] = n
    if n <= 3:
        return PlainTextResponse("too many requests", status_code=429,
                                 headers={"Retry-After": "1"})
    return HTMLResponse(_page("限流恢复页", f"<p>id = {html.escape(id)} ok</p>"))


@app.get("/slow/respond")
def slow_respond(id: str = "1"):
    time.sleep(1.5)
    return HTMLResponse(_page("慢响应页", f"<p>id = {html.escape(id)} ok</p>"))


# ------------------------------------------------------------------ 新增 XSS 上下文
@app.get("/xss/unquoted", response_class=HTMLResponse)
def xss_unquoted(q: str = "") -> str:
    # 漏洞点：无引号属性值
    body = f"<form><input type=text name=q value={q}></form>"
    return _page("无引号属性", body)


@app.get("/xss/href", response_class=HTMLResponse)
def xss_href(q: str = "/home") -> str:
    # 漏洞点：URL 属性未校验协议
    body = f'<p><a href="{q}">返回首页</a></p>'
    return _page("href 属性", body)


@app.get("/xss/inline_script", response_class=HTMLResponse)
def xss_inline_script(q: str = "") -> str:
    # 漏洞点：进入 <script> 块内
    body = f"<script>var q = \"{q}\";</script><p>搜索：内联脚本页</p>"
    return _page("脚本块内", body)


@app.get("/xss/comment", response_class=HTMLResponse)
def xss_comment(q: str = "") -> str:
    # 漏洞点：进入 HTML 注释内
    body = f"<!-- 搜索关键词：{q} --><p>结果页</p>"
    return _page("注释内", body)


# ------------------------------------------------------------------ SQLi
@app.get("/sqli/numeric", response_class=HTMLResponse)
def sqli_numeric(id: str = "1") -> str:
    # 漏洞点：直接把参数拼进 SQL
    sql = f"SELECT id, name, price FROM items WHERE id = {id}"
    try:
        conn = _conn()
        try:
            rows = conn.execute(sql).fetchall()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        return HTMLResponse(
            _page("SQL 错误", f"<pre>数据库查询失败：{html.escape(str(exc))}</pre>"
                              f"<p>query: {html.escape(sql)}</p>"),
            status_code=500,
        )
    body = f"<p>参数 id = {html.escape(id)}</p>{_render_items(rows)}"
    return _page("商品详情（数字型）", body)


@app.get("/sqli/numeric_fixed", response_class=HTMLResponse)
def sqli_numeric_fixed(id: str = "1") -> str:
    # 修复：参数化查询
    conn = _conn()
    try:
        rows = conn.execute("SELECT id, name, price FROM items WHERE id = ?", (id,)).fetchall()
    finally:
        conn.close()
    body = f"<p>参数 id = {html.escape(id)}</p>{_render_items(rows)}"
    return _page("商品详情（数字型，已修复）", body)


@app.get("/sqli/string", response_class=HTMLResponse)
def sqli_string(q: str = "") -> str:
    sql = f"SELECT id, name, price FROM items WHERE name LIKE '%{q}%'"
    try:
        conn = _conn()
        try:
            rows = conn.execute(sql).fetchall()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        return HTMLResponse(
            _page("SQL 错误", f"<pre>数据库查询失败：{html.escape(str(exc))}</pre>"
                              f"<p>query: {html.escape(sql)}</p>"),
            status_code=500,
        )
    body = f"<p>搜索关键词：{html.escape(q)}</p>{_render_items(rows)}"
    return _page("商品搜索（字符串型）", body)


@app.get("/sqli/string_fixed", response_class=HTMLResponse)
def sqli_string_fixed(q: str = "") -> str:
    conn = _conn()
    try:
        rows = conn.execute(
            "SELECT id, name, price FROM items WHERE name LIKE ?", (f"%{q}%",)
        ).fetchall()
    finally:
        conn.close()
    body = f"<p>搜索关键词：{html.escape(q)}</p>{_render_items(rows)}"
    return _page("商品搜索（字符串型，已修复）", body)


@app.get("/sqli/error500")
def sqli_error500(id: str = "1") -> JSONResponse:
    # 与数据库无关的错误：不应据此确认 SQL 注入
    raise ZeroDivisionError("application bug unrelated to database")


@app.get("/sqli/noise", response_class=HTMLResponse)
def sqli_noise(q: str = "") -> str:
    # 页面包含时间戳与随机广告位，基线不稳定
    rows = SEED_ITEMS
    noise = "".join(random.choices(string.ascii_letters, k=30))
    body = (
        f"<p>搜索：{html.escape(q)}</p>"
        f"<p>当前时间：{datetime.utcnow().isoformat()}</p>"
        f"<p>推荐内容：{noise}</p>"
        f"{_render_items([dict(id=r[0], name=r[1], price=r[2]) for r in rows])}"
    )
    return _page("动态内容页（含随机噪声）", body)


# ------------------------------------------------------------------ XSS
@app.get("/xss/reflect", response_class=HTMLResponse)
def xss_reflect(q: str = "") -> str:
    # 漏洞点：未编码直接输出到 HTML 文本
    return _page("搜索结果", f"<p>你搜索了：{q}</p><p>共 0 条结果。</p>")


@app.get("/xss/attr", response_class=HTMLResponse)
def xss_attr(q: str = "") -> str:
    # 漏洞点：未编码输出到双引号属性
    body = f'<form><input type="text" name="q" value="{q}"><button>搜索</button></form>'
    return _page("属性上下文", body)


@app.get("/xss/single", response_class=HTMLResponse)
def xss_single(q: str = "") -> str:
    body = f"<form><input type='text' name='q' value='{q}'><button>搜索</button></form>"
    return _page("单引号属性上下文", body)


@app.get("/xss/fixed", response_class=HTMLResponse)
def xss_fixed(q: str = "") -> str:
    # 修复：HTML 实体编码
    escaped = html.escape(q)
    return _page("搜索结果（已修复）", f"<p>你搜索了：{escaped}</p>")


@app.get("/xss/json")
def xss_json(q: str = ""):
    # 仅 JSON 反射：不构成 XSS
    return JSONResponse({"query": q, "results": [], "count": 0})


@app.get("/xss/csp", response_class=HTMLResponse)
def xss_csp(q: str = "") -> str:
    # 未转义但 CSP 禁止内联脚本
    resp = HTMLResponse(_page("CSP 保护页面", f"<p>你搜索了：{q}</p>"))
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'"
    )
    return resp


@app.get("/xss/script", response_class=HTMLResponse)
def xss_script(q: str = "") -> str:
    # 原始页面本来有脚本行为（弹窗按钮），输入已正确编码：不应因既有脚本确认 XSS
    body = f"""<p>你搜索了：{html.escape(q)}</p>
<script>window.addEventListener('load', function () {{
  // 页面自带行为，与本次测试标记无关
}});</script>
<button onclick="alert('legit button')">按钮</button>"""
    return _page("含既有脚本页面", body)


# ------------------------------------------------------------------ forms
@app.get("/form/search", response_class=HTMLResponse)
def form_search() -> str:
    body = """
<form action="/form/search_result" method="get">
  <label>关键词 <input type="text" name="keyword" value="laptop"></label>
  <button type="submit">搜索</button>
</form>
"""
    return _page("GET 搜索表单", body)


@app.get("/form/search_result", response_class=HTMLResponse)
def form_search_result(keyword: str = "") -> str:
    # 漏洞点（反射型 XSS + 拼接注入）
    sql = f"SELECT id, name, price FROM items WHERE name LIKE '%{keyword}%'"
    try:
        conn = _conn()
        try:
            rows = conn.execute(sql).fetchall()
        finally:
            conn.close()
            error = ""
    except Exception as exc:  # noqa: BLE001
        rows = []
        error = str(exc)
    body = f"<p>关键词：{keyword}</p>{_render_items(rows)}"
    if error:
        body += f"<pre>{html.escape(error)}</pre>"
    return _page("搜索结果", body)


@app.get("/form/comment", response_class=HTMLResponse)
def form_comment() -> str:
    body = """
<form action="/form/comment_submit" method="post">
  <label>留言 <input type="text" name="comment" value="hello"></label>
  <button type="submit">提交</button>
</form>
"""
    return _page("留言表单", body)


@app.post("/form/comment_submit", response_class=HTMLResponse)
def form_comment_submit(comment: str = Form("")) -> str:
    # 安全页面：正确编码
    return _page("留言已提交", f"<p>感谢留言：{html.escape(comment)}</p>")


@app.get("/form/post_reflect", response_class=HTMLResponse)
def form_post_reflect() -> str:
    body = """
<form action="/form/post_reflect_submit" method="post">
  <label>昵称 <input type="text" name="nick" value="guest"></label>
  <button type="submit">提交</button>
</form>
"""
    return _page("POST 回显表单", body)


@app.post("/form/post_reflect_submit", response_class=HTMLResponse)
def form_post_reflect_submit(nick: str = Form("")) -> str:
    # 漏洞点：POST 参数未编码直接输出
    return _page("提交结果", f"<p>你好，{nick}</p>")


# ------------------------------------------------------------------ 副作用探测靶点
# 用于验证扫描器默认不会向写操作接口发探测请求。
_WRITE_COUNTERS: dict = {}


def _bump(name: str) -> int:
    _WRITE_COUNTERS[name] = _WRITE_COUNTERS.get(name, 0) + 1
    return _WRITE_COUNTERS[name]


@app.get("/writes/summary")
def writes_summary():
    """测试与人工核对用：查看各写接口被调用的次数。"""
    return {"counters": dict(_WRITE_COUNTERS)}


@app.post("/writes/reset")
def writes_reset():
    _WRITE_COUNTERS.clear()
    return {"ok": True}


@app.post("/write/add", response_class=HTMLResponse)
def write_add(name: str = Form("")):
    # 有副作用：任何探测调用都会被计数
    _bump("add")
    return _page("新增成功", f"<p>已新增：{html.escape(name)}</p>")


@app.post("/write/delete", response_class=HTMLResponse)
def write_delete(id: str = Form("")):
    _bump("delete")
    return _page("删除成功", f"<p>已删除 id={html.escape(id)}</p>")


@app.post("/write/role", response_class=HTMLResponse)
def write_role(uid: str = Form(""), role: str = Form("")):
    _bump("role")
    return _page("角色已更新", f"<p>uid={html.escape(uid)} role={html.escape(role)}</p>")


@app.get("/write/delete_get", response_class=HTMLResponse)
def write_delete_get(id: str = "1"):
    # GET 但仍有副作用的接口——扫描器也应当跳过
    _bump("delete_get")
    return _page("已删除", f"<p>id={html.escape(id)}</p>")


@app.post("/write/search", response_class=HTMLResponse)
def write_search(q: str = ""):
    # 幂等查询，但用 POST：这类接口可通过 allowed_stateful_paths 放行
    _bump("search")
    conn = _conn()
    try:
        rows = conn.execute("SELECT id, name, price FROM items WHERE name LIKE ?", (f"%{q}%",)).fetchall()
    finally:
        conn.close()
    return _page("搜索（POST）", f"<p>关键词：{html.escape(q)}</p>{_render_items(rows)}")


@app.get("/safety/demo", response_class=HTMLResponse)
def safety_demo() -> str:
    """一个包含写操作表单与只读表单的页面，供爬虫过滤逻辑测试。"""
    body = """
<h3>写操作（默认应被跳过）</h3>
<form method="POST" action="/write/add"><input name="name" value="x"><button>新增</button></form>
<form method="POST" action="/write/delete"><input name="id" value="1"><button>删除</button></form>
<form method="POST" action="/write/role"><input name="uid" value="1"><input name="role" value="staff"><button>改角色</button></form>
<form method="GET" action="/write/delete_get"><input name="id" value="1"><button>GET 删除</button></form>
<h3>只读查询（默认应保留）</h3>
<form method="GET" action="/sqli/string"><input name="q" value="laptop"><button>搜索</button></form>
<form method="POST" action="/write/search"><input name="q" value="laptop"><button>POST 搜索</button></form>
"""
    return _page("副作用过滤演示", body)


@app.get("/plain", response_class=PlainTextResponse)
def plain() -> str:
    return "plain text endpoint"


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("LAB_PORT", "5000")))

# ------------------------------------------------------------------ SQL 上下文补充
@app.get("/sqli/quoted_numeric", response_class=HTMLResponse)
def sqli_quoted_numeric(id: str = "1"):
    # 数字型参数被当作字符串拼接：`WHERE id = '{id}'`
    sql = f"SELECT id, name, price FROM items WHERE id = '{id}'"
    try:
        conn = _conn()
        try:
            rows = conn.execute(sql).fetchall()
        finally:
            conn.close()
        error = ""
    except Exception as exc:  # noqa: BLE001
        rows = []
        error = str(exc)
    body = f"<p>参数 id = {html.escape(id)}</p>{_render_items(rows)}"
    if error:
        body += f"<pre>{html.escape(error)}</pre>"
    return _page("商品详情（引号包裹数字）", body)


@app.get("/sqli/sort", response_class=HTMLResponse)
def sqli_sort(sort: str = "name"):
    # 排序参数直接拼进 ORDER BY
    sql = f"SELECT id, name, price FROM items ORDER BY {sort}"
    try:
        conn = _conn()
        try:
            rows = conn.execute(sql).fetchall()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        return HTMLResponse(
            _page("SQL 错误", f"<pre>数据库查询失败：{html.escape(str(exc))}</pre>"),
            status_code=500,
        )
    return _page("商品排序", f"<p>排序：{html.escape(sort)}</p>{_render_items(rows)}")


@app.get("/sqli/time", response_class=HTMLResponse)
def sqli_time(id: str = "1"):
    # 模拟“时间盲注”后端：payload 含 SLEEP(n) 时延迟 n 秒，响应内容不变
    delay = 0.0
    m = re.search(r"SLEEP\((\d+)\)", id or "")
    if m:
        delay = float(m.group(1))
    if delay:
        time.sleep(delay)
    conn = _conn()
    try:
        rows = conn.execute("SELECT id, name, price FROM items WHERE id = ?", ("1",)).fetchall()
    finally:
        conn.close()
    return _page("商品详情（时间盲注场景）", f"<p>id = {html.escape(id)}</p>{_render_items(rows)}")


# ------------------------------------------------------------------ XSS 新上下文
@app.get("/xss/textarea", response_class=HTMLResponse)
def xss_textarea(q: str = "") -> str:
    return _page("文本域上下文", f"<textarea>{q}</textarea>")


@app.get("/xss/title", response_class=HTMLResponse)
def xss_title(q: str = "") -> str:
    return HTMLResponse(f"<!DOCTYPE html><html><head><title>{q}</title></head><body><p>x</p></body></html>")


@app.get("/xss/json_script", response_class=HTMLResponse)
def xss_json_script(q: str = "") -> str:
    return _page("JSON 脚本块", f'<script type="application/json">{{"q": "{q}"}}</script><p>x</p>')


@app.get("/xss/event", response_class=HTMLResponse)
def xss_event(q: str = "") -> str:
    return _page("事件属性", f"<button onclick=\"go('{q}')\">按钮</button>")


@app.get("/xss/srcdoc", response_class=HTMLResponse)
def xss_srcdoc(q: str = "") -> str:
    return _page("srcdoc 属性", f'<iframe srcdoc="{q}"></iframe>')


@app.get("/xss/multi", response_class=HTMLResponse)
def xss_multi(q: str = "") -> str:
    # 第一个反射点在 <template> 内（不会执行），第二个在正文（会执行）。
    # 只测第一个反射点的实现会漏掉这里。
    body = f"<template><p>{q}</p></template><p>你搜索了：{q}</p>"
    return _page("多处反射", body)


@app.get("/xss/dom", response_class=HTMLResponse)
def xss_dom(keyword: str = "") -> str:
    # 参数不进入 HTML，只被前端脚本读取：疑似 DOM 型 XSS
    return _page("DOM 场景", """
<p id="out">结果</p>
<script>
  const kw = new URLSearchParams(location.search).get('keyword');
  if (kw) { document.getElementById('out').textContent = kw; }
</script>
""")


# ------------------------------------------------------------------ 存储型 XSS 场景
_STORED: list = []


@app.post("/stored/submit", response_class=HTMLResponse)
def stored_submit(content: str = Form("")):
    _STORED.append(content)
    return _page("已提交", "<p>提交成功</p>")


@app.get("/stored/list", response_class=HTMLResponse)
def stored_list() -> str:
    items = "".join(f"<div class='item'>{c}</div>" for c in _STORED)
    return _page("存储内容", f"<div>{items}</div>")


@app.post("/stored/clear", response_class=HTMLResponse)
def stored_clear():
    _STORED.clear()
    return _page("已清空", "<p>ok</p>")


# ------------------------------------------------------------------ SSRF 场景
def _fetch_loopback_only(url: str) -> httpx.Response:
    """只允许抓取回环地址：这是测试靶场的限制，避免被当成真实 SSRF 跳板。"""
    from urllib.parse import urlsplit

    host = (urlsplit(url).hostname or "").lower()
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("靶场限制：只允许抓取回环地址")
    return httpx.get(url, timeout=5, trust_env=False)


@app.get("/ssrf/fetch", response_class=HTMLResponse)
def ssrf_fetch(url: str = "") -> str:
    if not url:
        return _page("SSRF（有漏洞）", """
<form method="get" action="/ssrf/fetch">
  <input name="url" size="50" value="http://127.0.0.1:5000/">
  <button>抓取</button>
</form>""")
    try:
        r = _fetch_loopback_only(url)
        body = f"<p>状态码：{r.status_code}</p><pre>{html.escape(r.text[:500])}</pre>"
    except Exception as exc:  # noqa: BLE001
        body = f"<p>抓取失败：{html.escape(str(exc))}</p>"
    return _page("SSRF 抓取结果", body)


@app.get("/ssrf/safe", response_class=HTMLResponse)
def ssrf_safe(url: str = "") -> str:
    # 修复版：拒绝一切外部抓取（演示“已阻止”）
    if not url:
        return _page("SSRF（已修复）", "<p>该接口不接受外部 URL。</p>")
    return _page("SSRF 已被阻止", "<p>请求被拒绝：不允许服务端抓取外部地址。</p>")


# ------------------------------------------------------------------ 文件上传场景
UPLOAD_DIR = BASE / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_UPLOAD_EXT = {".jpg", ".jpeg", ".png", ".pdf"}


def _ext(name: str) -> str:
    return ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""


@app.get("/upload", response_class=HTMLResponse)
def upload_page() -> str:
    return _page("文件上传（严格策略）", """
<form method="post" action="/upload" enctype="multipart/form-data">
  <input type="file" name="file" required>
  <button>上传</button>
</form>""")


@app.post("/upload", response_class=HTMLResponse)
async def upload_strict(file: UploadFile = File(...)):
    name = os.path.basename(file.filename or "upload.bin")
    if _ext(name) not in ALLOWED_UPLOAD_EXT:
        return _page("上传失败", "<p>文件类型不允许。</p>")
    data = await file.read()
    (UPLOAD_DIR / name).write_bytes(data)
    return _page("上传成功", f"<p>上传成功：<a href='/uploads/{html.escape(name)}'>/uploads/{html.escape(name)}</a></p>")


@app.get("/upload_weak", response_class=HTMLResponse)
def upload_weak_page() -> str:
    return _page("文件上传（弱策略）", """
<form method="post" action="/upload_weak" enctype="multipart/form-data">
  <input type="file" name="file" required>
  <button>上传</button>
</form>""")


@app.post("/upload_weak", response_class=HTMLResponse)
async def upload_weak(file: UploadFile = File(...)):
    # 漏洞：不校验类型
    name = os.path.basename(file.filename or "upload.bin")
    data = await file.read()
    (UPLOAD_DIR / name).write_bytes(data)
    return _page("上传成功", f"<p>上传成功：/uploads/{html.escape(name)}</p>")


@app.get("/uploads/{name}")
def uploaded_file(name: str):
    path = UPLOAD_DIR / os.path.basename(name)
    if not path.exists():
        return PlainTextResponse("not found", status_code=404)
    return FileResponse(str(path))


@app.get("/upload/delete", response_class=HTMLResponse)
def upload_delete(name: str = "") -> str:
    path = UPLOAD_DIR / os.path.basename(name)
    if path.exists():
        path.unlink()
        return _page("已清理", "<p>已删除测试文件</p>")
    return _page("无需清理", "<p>文件不存在</p>")


# ------------------------------------------------------------------ CSRF 场景
_ACCOUNT = {"email": "admin@lab.local"}


@app.get("/account", response_class=HTMLResponse)
def account_page() -> str:
    return _page("个人设置", f"<p>当前邮箱：<span id='email'>{html.escape(_ACCOUNT['email'])}</span></p>")


@app.get("/account_form", response_class=HTMLResponse)
def account_form() -> str:
    return _page("修改邮箱（无令牌）", f"""
<form method="post" action="/account/email">
  <input name="email" value="{html.escape(_ACCOUNT['email'])}">
  <button>保存</button>
</form>""")


@app.post("/account/email", response_class=HTMLResponse)
def account_email(email: str = Form("")):
    # 漏洞：不校验令牌、不校验 Origin
    _ACCOUNT["email"] = email
    return _page("已保存", f"<p>邮箱已更新为：{html.escape(email)}</p>")


@app.get("/account_form_protected", response_class=HTMLResponse)
def account_form_protected() -> str:
    return _page("修改邮箱（有令牌）", f"""
<form method="post" action="/account/email_protected">
  <input name="email" value="{html.escape(_ACCOUNT['email'])}">
  <input type="hidden" name="csrf_token" value="lab-token">
  <button>保存</button>
</form>""")


@app.post("/account/email_protected", response_class=HTMLResponse)
def account_email_protected(email: str = Form(""), csrf_token: str = Form("")):
    # 修复版：校验令牌
    if csrf_token != "lab-token":
        return _page("已拒绝", "<p>缺少或错误的 CSRF 令牌。</p>")
    _ACCOUNT["email"] = email
    return _page("已保存", f"<p>邮箱已更新为：{html.escape(email)}</p>")


@app.get("/account/reset", response_class=HTMLResponse)
def account_reset() -> str:
    _ACCOUNT["email"] = "admin@lab.local"
    return _page("已重置", "<p>邮箱已恢复默认</p>")


# ------------------------------------------------------------------ SPA / XHR 场景
@app.get("/spa", response_class=HTMLResponse)
def spa_page() -> str:
    return _page("SPA 页面", """
<div id="out">loading</div>
<script>
  fetch('/spa/api?tag=hello').then(r => r.text()).then(t => {
    document.getElementById('out').textContent = t;
  });
  fetch('/spa/api', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({filter: {keyword: 'a'}, page: 1})
  });
</script>""")


@app.get("/spa/api", response_class=JSONResponse)
def spa_api_get(tag: str = ""):
    return JSONResponse({"tag": tag, "items": [{"id": 1, "name": tag}]})


@app.post("/spa/api", response_class=JSONResponse)
def spa_api_post(payload: dict):
    return JSONResponse({"received": payload, "items": []})


@app.get("/xss/dom_inner", response_class=HTMLResponse)
def xss_dom_inner(keyword: str = "") -> str:
    # 参数不进入服务端 HTML，前端脚本把它写入 innerHTML：典型 DOM XSS
    return _page("DOM innerHTML", """
<p id="out"></p>
<script>
  const kw = new URLSearchParams(location.search).get('keyword');
  if (kw) { document.getElementById('out').innerHTML = kw; }
</script>""")



# ------------------------------------------------------------------ 越权场景
@app.get("/authz/admin", response_class=HTMLResponse)
def authz_admin(request: Request):
    if _current_user(request) != "admin":
        return HTMLResponse(_page("拒绝访问", "<p>403 需要管理员权限</p>"), status_code=403)
    return _page("管理数据", "<p>ADMIN-ONLY 员工薪资汇总：alice 18000，bob 15000，carol 16000</p>")


@app.get("/authz/insecure", response_class=HTMLResponse)
def authz_insecure():
    # 漏洞：未做任何鉴权，匿名即可读取
    return _page("公开数据", "<p>PUBLIC-SECRET 客户名单：alice / bob / carol，合同金额 120000</p>")


@app.get("/authz/idor", response_class=HTMLResponse)
def authz_idor(request: Request, id: str = "1"):
    # 漏洞：任何登录用户都能读取任意员工记录（未做对象级授权）
    if _current_user(request) is None:
        return RedirectResponse("/gate?next=/authz/idor", status_code=302)
    return _page("员工详情", f"<p>IDOR-DATA 员工 {html.escape(id)}：Alice，薪资 18000，身份证 000000000000000000</p>")


@app.get("/authz/leak", response_class=HTMLResponse)
def authz_leak(user_id: str = "1"):
    # 漏洞：带对象 ID，且完全未鉴权
    return _page("客户资料", f"<p>LEAK 客户 {html.escape(user_id)}：Alice，合同金额 120000</p>")
