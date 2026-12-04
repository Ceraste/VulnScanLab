#!/usr/bin/env python
"""对已授权目标执行扫描。目标无关：只给 URL（+ 可选账号），其余由扫描器自行发现。

最小用法（无需登录的站点）：
  .venv/Scripts/python.exe scripts/scan_authorized_target.py --base-url https://target.example

需要登录的站点（只给账号密码，登录表单由扫描器自动发现）：
  .venv/Scripts/python.exe scripts/scan_authorized_target.py --base-url https://target.example \
      --username admin --password 'Passw0rd!'

带邀请码门禁的站点（把邀请码当作额外字段）：
  ... --username admin --password 'Passw0rd!' --extra-field invite_code=XXXX

可选：--spec 提供固定输入点（我们不推荐，只在爬虫找不到入口时使用）。
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlsplit

import httpx

# 显式关闭 trust_env：本机系统代理常把 https 指向本地明文端口，会导致 TLS 握手失败。
API_CLIENT = httpx.Client(timeout=30.0, trust_env=False)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser()
    p.add_argument("--base-url", required=True)
    p.add_argument("--api", default="http://127.0.0.1:8010")
    p.add_argument("--name", default="")
    p.add_argument("--out", default="")

    # 认证（全部可选）
    p.add_argument("--username", default="")
    p.add_argument("--password", default="")
    p.add_argument("--extra-field", action="append", default=[],
                   help="额外登录字段 key=value，如 invite_code=XXXX（可多次）")
    p.add_argument("--login-paths", default="",
                   help="覆盖默认登录路径特征，逗号分隔（一般不需要）")
    p.add_argument("--account", action="append", default=[],
                   help="附加测试账号，格式 名称:用户名:密码[:high|medium|low]，可多次指定")
    p.add_argument("--account-anon", action="append", default=[],
                   help="附加匿名身份名称，可多次指定（用于未授权访问检测）")
    p.add_argument("--no-auto-login", action="store_true")

    # 采集
    p.add_argument("--spec", default="", help="固定输入点清单（可选，不推荐）")
    p.add_argument("--entry-url", action="append", default=[],
                   help="显式入口 URL，可多次指定（默认只用基础 URL）")
    p.add_argument("--depth", type=int, default=2)
    p.add_argument("--max-pages", type=int, default=30)
    p.add_argument("--render-js", action="store_true", help="用浏览器渲染后采集（SPA）")

    # 检测
    p.add_argument("--module", default="sqli,xss")
    p.add_argument("--rate", type=float, default=2.0)
    p.add_argument("--budget", type=int, default=800)
    p.add_argument("--proxy", default="", help="显式代理，如 http://127.0.0.1:8080")
    p.add_argument("--timeout", type=int, default=1800)
    p.add_argument("--limits-json", default="",
                   help="追加 limits 配置的 JSON 文件（upload / csrf / ssrf_wait_seconds 等）")

    # 副作用控制（默认安全：只测无副作用的请求）
    p.add_argument("--allow-path", action="append", default=[],
                   help="放行某个写路径前缀（如 POST 查询接口），可多次指定")
    p.add_argument("--allow-stateful", action="store_true",
                   help="危险：允许探测所有写操作接口。仅在可回滚的靶场使用")
    return p.parse_args()


def build_login_config(args) -> Optional[Dict]:
    if args.no_auto_login or not args.username or not args.password:
        return None
    extras: Dict[str, str] = {}
    for item in args.extra_field:
        if "=" in item:
            k, v = item.split("=", 1)
            extras[k.strip()] = v
    cfg: Dict = {
        "auto_discover": True,
        "username": args.username,
        "password": args.password,
        "extra_fields": extras,
    }
    if args.login_paths:
        cfg["login_paths"] = [p.strip() for p in args.login_paths.split(",") if p.strip()]
    return cfg


def load_spec_points(path: str) -> List[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    points = data.get("points", data if isinstance(data, list) else [])
    out = []
    for item in points:
        out.append({
            "method": item.get("method", "GET").upper(),
            "path": item["path"],
            "values": {str(k): str(v) for k, v in (item.get("parameters") or {}).items()},
        })
    return out


def create_target(api: str, base_url: str, name: str, rate: float) -> str:
    parsed = urlsplit(base_url)
    hostname = parsed.hostname or ""
    payload = {
        "name": name or f"authorized-{hostname}",
        "base_url": base_url.rstrip("/") + "/",
        # 端口置空 = 任意端口，覆盖 http→https 跳转
        "allowed_hosts": [{"host": hostname, "port": None}],
        "allowed_path_prefixes": ["/"],
        "max_requests_per_second": rate,
        "verify_tls": True,
        "description": "授权测试目标",
    }
    r = API_CLIENT.post(f"{api}/api/targets", json=payload)
    if r.status_code == 400:
        payload["verify_tls"] = False   # 自签名证书场景
        r = API_CLIENT.post(f"{api}/api/targets", json=payload)
    r.raise_for_status()
    return r.json()["id"]


def build_templates(base: str, points: List[dict]) -> List[dict]:
    templates = []
    for p in points:
        url = base.rstrip("/") + "/" + p["path"].lstrip("/")
        if p["method"] == "GET":
            templates.append({
                "method": "GET", "url": url, "headers": {}, "body": "", "content_type": "",
                "parameters": [{"name": k, "location": "query", "original_value": v}
                               for k, v in p["values"].items()],
            })
        else:
            body = "&".join(f"{k}={v}" for k, v in p["values"].items())
            templates.append({
                "method": "POST", "url": url,
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": body, "content_type": "application/x-www-form-urlencoded",
                "parameters": [{"name": k, "location": "form", "original_value": v}
                               for k, v in p["values"].items()],
            })
    return templates


def main() -> int:
    args = parse_args()
    base = args.base_url.rstrip("/")

    target_id = create_target(args.api, base, args.name, args.rate)
    print(f"[api] target={target_id}")

    limits: Dict = {
        "rate_per_second": args.rate,
        "request_budget": args.budget,
        "crawl_depth": args.depth,
        "crawl_max_pages": args.max_pages,
    }
    if args.proxy:
        limits["proxy"] = args.proxy
    if args.render_js:
        limits["render_js"] = True
    if args.allow_path:
        limits["allowed_stateful_paths"] = list(args.allow_path)
        print(f"[safety] 放行写路径前缀：{args.allow_path}")
    if args.allow_stateful:
        limits["allow_stateful"] = True
        print("[safety] 警告：已允许探测写操作接口，目标数据可能被修改")

    login_config = build_login_config(args)
    if login_config:
        limits["login"] = login_config
        print(f"[auth] 自动登录：用户名={login_config['username']}，"
              f"额外字段={list(login_config['extra_fields'].keys()) or '无'}")

    extra_accounts = []
    for spec in args.account:
        parts = spec.split(":", 3)
        if len(parts) < 3:
            raise SystemExit("--account 格式应为 名称:用户名:密码[:权限]")
        name, username, password = parts[0], parts[1], parts[2]
        level = parts[3] if len(parts) > 3 else "low"
        if level not in ("high", "medium", "low"):
            raise SystemExit("--account 权限只能是 high / medium / low")
        extra_accounts.append({"name": name, "username": username,
                               "password": password, "level": level})
    for name in args.account_anon:
        extra_accounts.append({"name": name, "anonymous": True})
    if extra_accounts:
        merged = list(limits.get("accounts") or []) + extra_accounts
        limits["accounts"] = merged
        print(f"[authz] 附加账号：{[a['name'] for a in extra_accounts]}")

    if args.limits_json:
        extra = json.loads(Path(args.limits_json).read_text(encoding="utf-8"))
        if not isinstance(extra, dict):
            raise SystemExit("--limits-json 必须是一个 JSON 对象")
        limits.update(extra)
        print(f"[limits] 已合并 {args.limits_json}：{sorted(extra.keys())}")

    payload: Dict = {
        "target_id": target_id,
        "modules": [m.strip() for m in args.module.split(",") if m.strip()],
        "limits": limits,
    }
    if args.spec:
        points = load_spec_points(args.spec)
        payload["entry_urls"] = [base + "/"]
        payload["request_templates"] = build_templates(base, points)
        print(f"[spec] 固定 {len(points)} 个输入点")
    else:
        payload["entry_urls"] = list(args.entry_url) or [base + "/"]
        print(f"[crawl] 从 {', '.join(payload['entry_urls'])} 自动发现输入点"
              f"（depth={args.depth}, max_pages={args.max_pages}）")

    r = API_CLIENT.post(f"{args.api}/api/tasks", json=payload)
    r.raise_for_status()
    task_id = r.json()["id"]
    print(f"[api] task={task_id} 排队中…")

    deadline = time.time() + args.timeout
    last = ""
    while time.time() < deadline:
        t = API_CLIENT.get(f"{args.api}/api/tasks/{task_id}").json()
        state = (f"{t['status']}/{t['phase']} {t['input_point_done']}/{t['input_point_total']} "
                 f"req={t['request_count']} find={t['finding_count']} auth={t.get('auth_status','-')}")
        if state != last:
            print(f"[task] {state}")
            last = state
        if t["status"] in ("completed", "failed", "cancelled", "interrupted"):
            break
        time.sleep(3)

    findings = API_CLIENT.get(f"{args.api}/api/tasks/{task_id}/findings").json()
    detail = API_CLIENT.get(f"{args.api}/api/tasks/{task_id}").json()
    out = args.out or f"storage/scan_{task_id}.json"
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps({"task": detail, "findings": findings,
                                     "report_url": f"{args.api}/api/tasks/{task_id}/report"},
                                    ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"[done] {detail['status']} findings={len(findings)} -> {out}")
    if detail.get("auth_status") not in ("none", "ok"):
        print(f"[warn] auth_status={detail.get('auth_status')}: {detail.get('auth_detail')}")
    for m in detail.get("module_runs", []):
        print(f"  module {m['module']}: {m['status']} points {m['points_done']}/{m['points_total']} "
              f"unsupported={m['points_unsupported']} req={m['requests_made']} find={m['findings_count']}"
              + (f" | {m['unsupported_reason'][:160]}" if m["unsupported_reason"] else ""))
    for f in findings:
        print(f"  {f['status']:<9} {f['category']:<5} {f['confidence']:<6} {f['rule_id']:<24} "
              f"{f['method']} {f['url']} [{f['parameter_location']}:{f['parameter_name']}]")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)