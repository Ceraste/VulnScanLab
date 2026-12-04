#!/usr/bin/env python
"""极简 Markdown → 单文件 HTML 转换器（项目内文档用，无第三方依赖）。

支持：标题、段落、加粗/斜体、行内代码、围栏代码块、无序/有序列表、
表格、水平线、链接、块引用。输出带打印样式，可直接浏览器打印为 PDF。

用法：
  python scripts/md_to_html.py docs/midterm-defense-report.md docs/midterm-defense-report.html
"""
from __future__ import annotations

import html
import re
import sys
from pathlib import Path

CSS = """
:root { --fg:#1f2328; --muted:#57606a; --line:#d0d7de; --bg:#fff; --code:#f6f8fa; --accent:#0b5cad; }
* { box-sizing: border-box; }
body { margin: 0 auto; padding: 48px 56px 72px; max-width: 940px; background: var(--bg);
       color: var(--fg); font: 15px/1.78 -apple-system, "Segoe UI", "Microsoft YaHei", serif; }
h1 { font-size: 30px; margin: 0 0 6px; letter-spacing: .5px; }
h2 { font-size: 21px; margin: 34px 0 12px; padding-bottom: 6px; border-bottom: 2px solid var(--line); }
h3 { font-size: 17px; margin: 24px 0 8px; }
h4 { font-size: 15px; margin: 18px 0 6px; }
p { margin: 8px 0; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
hr { border: none; border-top: 1px solid var(--line); margin: 28px 0; }
code { font-family: Consolas, "Courier New", monospace; font-size: 13px;
       background: var(--code); padding: 1px 5px; border-radius: 4px; }
pre { background: var(--code); border: 1px solid var(--line); border-radius: 6px;
      padding: 12px 14px; overflow-x: auto; line-height: 1.55; }
pre code { background: none; padding: 0; font-size: 12.5px; }
table { border-collapse: collapse; width: 100%; margin: 14px 0; font-size: 13.5px; }
th, td { border: 1px solid var(--line); padding: 7px 10px; text-align: left; vertical-align: top; }
th { background: #eef1f4; font-weight: 600; }
tr:nth-child(even) td { background: #fbfcfd; }
ul, ol { margin: 8px 0; padding-left: 24px; }
li { margin: 3px 0; }
blockquote { margin: 12px 0; padding: 8px 14px; border-left: 3px solid var(--line);
             color: var(--muted); background: #fafbfc; }
@media print {
  body { padding: 0; max-width: none; font-size: 11.5pt; line-height: 1.65; }
  h2 { page-break-after: avoid; }
  table, pre { page-break-inside: avoid; }
  a { color: inherit; }
}
@page { margin: 18mm 16mm; }
"""


def _inline(text: str) -> str:
    """行内元素：先转义，再替换代码/加粗/斜体/链接。"""
    codes: list[str] = []

    def stash(m: re.Match) -> str:
        codes.append(html.escape(m.group(1)))
        return f"\x00{len(codes) - 1}\x00"

    text = re.sub(r"`([^`]+)`", stash, text)
    text = html.escape(text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    for i, code in enumerate(codes):
        text = text.replace(f"\x00{i}\x00", f"<code>{code}</code>")
    return text


def _table(lines: list[str]) -> str:
    rows = []
    for line in lines:
        if re.fullmatch(r"\s*\|?[\s:|-]+\|?\s*", line) and "-" in line:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        rows.append(cells)
    if not rows:
        return ""
    header, body = rows[0], rows[1:]
    out = ["<table>", "<thead><tr>"]
    out += [f"<th>{_inline(c)}</th>" for c in header]
    out.append("</tr></thead>")
    if body:
        out.append("<tbody>")
        for row in body:
            out.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in row) + "</tr>")
        out.append("</tbody>")
    out.append("</table>")
    return "\n".join(out)


def convert(md: str) -> str:
    lines = md.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]

        if not line.strip():
            i += 1
            continue

        # 围栏代码块
        if line.startswith("```"):
            i += 1
            buf = []
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            out.append(f"<pre><code>{html.escape(chr(10).join(buf))}</code></pre>")
            continue

        # 标题
        m = re.match(r"^(#{1,6})\s+(.*)$", line)
        if m:
            level = len(m.group(1))
            out.append(f"<h{level}>{_inline(m.group(2).strip())}</h{level}>")
            i += 1
            continue

        # 水平线
        if re.fullmatch(r"\s*-{3,}\s*", line):
            out.append("<hr>")
            i += 1
            continue

        # 表格
        if line.strip().startswith("|"):
            buf = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                buf.append(lines[i])
                i += 1
            out.append(_table(buf))
            continue

        # 块引用
        if line.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].startswith(">"):
                buf.append(lines[i].lstrip(">").strip())
                i += 1
            out.append(f"<blockquote>{_inline(' '.join(buf))}</blockquote>")
            continue

        # 无序列表
        if re.match(r"^\s*[-*]\s+", line):
            buf = []
            while i < len(lines) and re.match(r"^\s*[-*]\s+", lines[i]):
                buf.append(re.sub(r"^\s*[-*]\s+", "", lines[i]))
                i += 1
            out.append("<ul>" + "".join(f"<li>{_inline(x)}</li>" for x in buf) + "</ul>")
            continue

        # 有序列表
        if re.match(r"^\s*\d+\.\s+", line):
            buf = []
            while i < len(lines) and re.match(r"^\s*\d+\.\s+", lines[i]):
                buf.append(re.sub(r"^\s*\d+\.\s+", "", lines[i]))
                i += 1
            out.append("<ol>" + "".join(f"<li>{_inline(x)}</li>" for x in buf) + "</ol>")
            continue

        # 段落
        buf = []
        while i < len(lines) and lines[i].strip() and not re.match(
            r"^(#{1,6}\s|```|\||>|\s*[-*]\s|\s*\d+\.\s|-{3,}\s*$)", lines[i]
        ):
            buf.append(lines[i].strip())
            i += 1
        out.append(f"<p>{_inline(' '.join(buf))}</p>")

    return "\n".join(out)


def build(md_path: Path, out_path: Path, title: str) -> None:
    body = convert(md_path.read_text(encoding="utf-8"))
    page = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>{CSS}</style>
</head>
<body>
{body}
</body>
</html>
"""
    out_path.write_text(page, encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("usage: python scripts/md_to_html.py <input.md> <output.html> [title]")
        sys.exit(1)
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    build(src, dst, sys.argv[3] if len(sys.argv) > 3 else src.stem)
    print(f"{src} -> {dst} ({dst.stat().st_size} bytes)")
