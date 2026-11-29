"""浏览器验证集成测试：确认反射型 XSS 在本机靶场中被真正执行。

若 Chromium 不可用则跳过（不伪装成功）。
"""
from __future__ import annotations

import pytest

pytestmark = pytest.mark.skipif(
    __import__("os").environ.get("VULNSCAN_BROWSER", "1") in ("0", "false", "False"),
    reason="browser disabled via VULNSCAN_BROWSER=0",
)


@pytest.fixture(scope="module")
def validator(lab_server):
    from urllib.parse import urlsplit
    from app.scanner.browser import BrowserValidator, BrowserUnavailable
    from app.scanner.http_client import ScopeLimits

    parsed = urlsplit(lab_server)
    scope = ScopeLimits(hosts=[(parsed.hostname, parsed.port)], path_prefixes=["/"])
    v = BrowserValidator(scope, timeout_ms=8000)
    try:
        v._ensure_browser()
    except BrowserUnavailable as exc:
        pytest.skip(f"chromium unavailable: {exc}")
    yield v
    v.close()


def test_browser_confirms_reflected_xss_html_text(validator, lab_server):
    token = "tok_html_text_01"
    payload = f"<script>__vulnscan_report('{token}')</script>"
    from urllib.parse import quote
    url = f"{lab_server}/xss/reflect?q={quote(payload)}"
    result = validator.verify_get(url, token)
    assert result.executed, f"expected execution, got {result.summary()}"
    assert token in result.tokens


def test_browser_blocks_csp_page(validator, lab_server):
    token = "tok_csp_01"
    payload = f"<script>__vulnscan_report('{token}')</script>"
    from urllib.parse import quote
    url = f"{lab_server}/xss/csp?q={quote(payload)}"
    result = validator.verify_get(url, token)
    assert not result.executed, "CSP must block inline script execution"


def test_browser_does_not_execute_encoded_reflection(validator, lab_server):
    token = "tok_fixed_01"
    payload = f"<script>__vulnscan_report('{token}')</script>"
    from urllib.parse import quote
    url = f"{lab_server}/xss/fixed?q={quote(payload)}"
    result = validator.verify_get(url, token)
    assert not result.executed