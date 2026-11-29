"""基线采集与响应规范化/差异比较。

用法：对同一输入点重复采样若干次，检查基线是否稳定；不稳定时返回“无法可靠判断”。
"""
from __future__ import annotations

import difflib
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .models import HTTPResponse

_WS_RE = re.compile(r"\s+")
_SCRIPT_RE = re.compile(r"<(script|style)\b.*?</\1>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


def normalize_text(text: str) -> str:
    """规范化正文：去脚本/样式、去标签、压缩空白。用于业务差异判断。"""
    text = text or ""
    text = _SCRIPT_RE.sub(" ", text)
    text = _TAG_RE.sub(" ", text)
    text = _WS_RE.sub(" ", text)
    return text.strip()


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:16]


def text_similarity(a: str, b: str) -> float:
    """约 0..1；空内容返回 0。"""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


_ROW_TAG_RE = re.compile(r"<tr\b", re.IGNORECASE)
_LI_TAG_RE = re.compile(r"<li\b", re.IGNORECASE)


def business_rows(text: str) -> int:
    """粗略的“业务结果数量”：表格行数优先，其次列表项数。

    用于布尔差异判断中“真条件是否回到基线行为”，比整页文本比对更抗回显干扰。
    """
    text = text or ""
    rows = len(_ROW_TAG_RE.findall(text))
    if rows:
        return rows
    items = len(_LI_TAG_RE.findall(text))
    if items:
        return items
    return -1


@dataclass
class BaselineSample:
    samples: List[HTTPResponse] = field(default_factory=list)
    normalized: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.samples) and all(s.ok for s in self.samples)

    @property
    def stable(self) -> bool:
        if len(self.normalized) < 2:
            return True
        base = self.normalized[0]
        return all(text_similarity(base, other) >= 0.995 for other in self.normalized[1:])

    @property
    def volatility(self) -> float:
        """0 = 完全稳定，1 = 完全不同。"""
        if len(self.normalized) < 2:
            return 0.0
        base = self.normalized[0]
        return max(1.0 - text_similarity(base, other) for other in self.normalized[1:])

    @property
    def representative(self) -> Optional[HTTPResponse]:
        return self.samples[0] if self.samples else None

    @property
    def representative_text(self) -> str:
        return self.normalized[0] if self.normalized else ""

    @property
    def statuses(self) -> List[int]:
        return [s.status_code for s in self.samples]

    def summary(self) -> Dict[str, Any]:
        return {
            "samples": len(self.samples),
            "statuses": self.statuses,
            "stable": self.stable,
            "volatility": round(self.volatility, 4),
            "lengths": [len(n) for n in self.normalized],
        }


def collect_baseline(client, template, overrides: Optional[Dict[str, Any]] = None,
                     samples: int = 3) -> BaselineSample:
    result = BaselineSample()
    for _ in range(max(1, samples)):
        resp = client.replay(template, overrides=overrides)
        result.samples.append(resp)
        result.normalized.append(normalize_text(resp.text))
    return result


@dataclass
class DiffReport:
    status_changed: bool
    length_delta: int
    similarity: float
    meaningful: bool                 # 差异是否足以作为业务差异证据
    reasons: List[str] = field(default_factory=list)

    def summary(self) -> str:
        return (f"status_changed={self.status_changed} "
                f"len_delta={self.length_delta:+d} "
                f"similarity={self.similarity:.3f} "
                f"meaningful={self.meaningful} "
                f"reasons={','.join(self.reasons) or '-'}")


def compare_responses(baseline: BaselineSample, probe: HTTPResponse,
                      *, similarity_threshold: float = 0.995) -> DiffReport:
    """比较基线与探测响应，输出可解释的差异摘要。

    仅当基线稳定且差异可重复时，调用方才应据此提升置信度。
    """
    reasons: List[str] = []
    if probe.error:
        return DiffReport(False, 0, 0.0, False, [f"probe_error:{probe.error[:80]}"])
    base_resp = baseline.representative
    if base_resp is None or not base_resp.ok:
        return DiffReport(False, 0, 0.0, False, ["baseline_unavailable"])

    status_changed = probe.status_code != base_resp.status_code
    base_norm = baseline.representative_text
    probe_norm = normalize_text(probe.text)
    sim = text_similarity(base_norm, probe_norm)
    delta = len(probe_norm) - len(base_norm)

    if status_changed:
        reasons.append(f"status {base_resp.status_code}->{probe.status_code}")
    if sim < similarity_threshold:
        reasons.append(f"similarity {sim:.3f} < {similarity_threshold}")
    if not baseline.stable:
        reasons.append("baseline_unstable")

    meaningful = (not status_changed) and sim < similarity_threshold and baseline.stable
    return DiffReport(status_changed, delta, sim, meaningful, reasons)


def find_all(haystack: str, needle: str, limit: int = 5) -> List[int]:
    positions: List[int] = []
    start = 0
    while len(positions) < limit:
        idx = haystack.find(needle, start)
        if idx < 0:
            break
        positions.append(idx)
        start = idx + max(1, len(needle))
    return positions


def context_around(text: str, index: int, before: int = 80, after: int = 120) -> str:
    start = max(0, index - before)
    return text[start:index + after]


def extract_titles(text: str) -> Tuple[str, ...]:
    titles = re.findall(r"<title[^>]*>(.*?)</title>", text or "", re.IGNORECASE | re.DOTALL)
    return tuple(t.strip() for t in titles)