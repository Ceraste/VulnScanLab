"""请求副作用分类：默认只允许探测“幂等、无副作用”的请求。

为什么需要这一层：
扫描器曾把 /employee/add、/employee/delete、/admin/user/role 这类写操作表单
当作普通输入点，SQL 布尔探测（`AND 1=1`）直接造成真实数据变更（新增记录、
删除员工、修改角色）。注入探测必须是可重复且无副作用的，因此：

- 默认只测 GET/HEAD/OPTIONS，且路径不含写操作动词；
- POST 等非幂等请求默认禁止，除非其路径在显式白名单内；
- 表单里含密码/金额等敏感字段时，即使方法为 POST 也直接拒绝。

判定结果是“允许/拒绝 + 原因”，原因会被记录到任务里，便于报告说明覆盖范围。
"""
from __future__ import annotations

import re
from typing import Iterable, Optional, Sequence, Tuple

IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# 路径中出现这些“动作词”即视为写操作（GET 也可能有副作用，例如 /delete?id=1）
# 终止条件用“后面不是字母数字”而不是固定分隔符，这样 delete_get / create_user
# / update.post 这类写法同样能识别，而 /orders、/news 这类正常路径不会误判。
WRITE_PATH_RE = re.compile(
    r"/(?:"
    r"add|create|new|save|store|update|edit|modify|change|set|"
    r"delete|remove|destroy|drop|purge|truncate|"
    r"upload|import|export|sync|migrate|backfill|"
    r"reset|revoke|grant|approve|reject|publish|send|submit|"
    r"role|roles|permission|permissions|password|passwd|pwd|"
    r"logout|signout|exit|kill|shutdown|restart|"
    r"pay|payment|transfer|withdraw|refund|order|checkout|purchase|bind|unbind|"
    r"enable|disable|activate|deactivate"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

# 表单字段里出现这些名称，说明这次提交会改动凭据、资金或文件
SENSITIVE_FIELD_RE = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|csrf|nonce|credit|card|cvv|amount|price|"
    r"balance|salary|id_?card|ssn|file|upload)",
    re.IGNORECASE,
)


# 即使勾选“允许写操作”，也不应自动探测的端点：改密码/改角色/重置二次验证等。
# 这类请求一旦被注入探测命中，会直接锁死账号或破坏权限，无法自动恢复。
# 确实需要时，必须在 allowed_stateful_paths 里逐条显式放行。
HARD_DENY_PATH_RE = re.compile(
    r"/(?:password|passwd|pwd|change-?password|reset-?password|"
    r"2fa|mfa|otp|verify-?code|backup-?codes|"
    r"role|roles|permission|permissions|grant|revoke|privilege|privileges)"
    r"(?![a-z0-9])",
    re.IGNORECASE,
)


class StateChangingBlocked(Exception):
    """拦截了一次可能产生副作用的探测请求。"""


def is_hard_denied(url: str) -> bool:
    """凭据/权限类端点：默认任何模式下都不探测。"""
    return bool(HARD_DENY_PATH_RE.search(path_of(url)))


def normalize_prefixes(prefixes: Optional[Iterable[str]]) -> Tuple[str, ...]:
    out = []
    for p in prefixes or ():
        p = str(p or "").strip()
        if not p:
            continue
        out.append(p if p.startswith("/") else "/" + p)
    return tuple(out)


def path_of(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return url or "/"


def is_allowlisted(url: str, allowlist: Sequence[str]) -> bool:
    """路径前缀白名单；命中才放行写操作。"""
    if not allowlist:
        return False
    path = path_of(url)
    return any(path.startswith(prefix) for prefix in allowlist)


def classify(
    method: str,
    url: str,
    field_names: Optional[Iterable[str]] = None,
    allowlist: Sequence[str] = (),
) -> Tuple[bool, str]:
    """判断这次请求能否用于注入探测。返回 (allowed, reason)。"""
    method = (method or "GET").upper()
    path = path_of(url)

    # 1) 显式白名单优先（例如某站点用 POST /search 做查询）
    if is_allowlisted(url, allowlist):
        return True, "allowlisted"

    # 2) 路径含写操作动词：无论方法是什么都拒绝
    if WRITE_PATH_RE.search(path):
        return False, f"path implies state change ({path})"

    # 3) 非幂等方法默认拒绝
    if method not in IDEMPOTENT_METHODS:
        return False, f"non-idempotent method {method}"

    # 4) 幂等方法但携带敏感字段名（少见：GET 表单里塞了密码）
    if field_names:
        for name in field_names:
            if SENSITIVE_FIELD_RE.search(str(name)):
                return False, f"sensitive field name {name!r}"

    return True, "idempotent"


def assert_allowed(method: str, url: str, field_names: Optional[Iterable[str]] = None,
                   allowlist: Sequence[str] = ()) -> None:
    allowed, reason = classify(method, url, field_names, allowlist)
    if not allowed:
        raise StateChangingBlocked(f"{method} {url} blocked: {reason}")