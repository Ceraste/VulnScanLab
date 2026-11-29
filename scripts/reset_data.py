#!/usr/bin/env python
"""把扫描系统恢复到“初次使用”状态。

清理内容：
- 系统数据库（目标、任务、模块执行记录、发现、证据）
- 生成的报告、截图、扫描结果 JSON、侦察缓存
保留内容：
- 代码、虚拟环境、前端构建产物
- 本地靶场自己的数据库 lab/lab.db（那是“被扫描目标”的数据，不属于扫描系统）

用法（项目根目录）：
  .venv/Scripts/python.exe scripts/reset_data.py            # 停服务并清理，保持停止
  .venv/Scripts/python.exe scripts/reset_data.py --no-stop  # 服务已停时直接清理
  .venv/Scripts/python.exe scripts/reset_data.py --keep-artifacts  # 只删数据库
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA = ROOT / "storage"
SCRIPT_DIR = Path(__file__).resolve().parent


def data_dir() -> Path:
    return Path(os.environ.get("VULNSCAN_DATA_DIR", DEFAULT_DATA))


def run_stop_script() -> None:
    ps1 = SCRIPT_DIR / "stop_all.ps1"
    if not ps1.exists():
        print(f"[warn] 找不到停止脚本 {ps1}")
        return
    print("[1/3] 停止本地服务并释放端口…")
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1)],
            check=False, timeout=120,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] 停止脚本执行异常：{type(exc).__name__}: {exc}")


def remove_file(path: Path, retries: int = 5) -> bool:
    for attempt in range(retries):
        try:
            if path.exists():
                path.unlink()
            return True
        except PermissionError:
            time.sleep(0.4)
    return not path.exists()


def reset_db(data: Path) -> list[str]:
    removed: list[str] = []
    for name in ("scanner.db", "scanner.db-wal", "scanner.db-shm"):
        p = data / name
        if remove_file(p):
            if p.exists() is False:
                removed.append(name)
        else:
            print(f"[warn] 无法删除 {p}（可能仍被进程占用）")
    return removed


def reset_artifacts(data: Path) -> list[str]:
    removed: list[str] = []
    for pattern in ("scan_*.json", "report*.html"):
        for p in data.glob(pattern):
            if remove_file(p):
                removed.append(p.name)

    for sub in ("reports", "screenshots", "recon"):
        d = data / sub
        if d.exists():
            shutil.rmtree(d, ignore_errors=True)
            removed.append(f"{sub}/")
        d.mkdir(parents=True, exist_ok=True)
    return removed


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-stop", action="store_true", help="跳过停止服务（服务已停止时用）")
    parser.add_argument("--keep-artifacts", action="store_true",
                        help="只清数据库，保留报告/截图/侦察缓存")
    args = parser.parse_args()

    data = data_dir()
    print(f"数据目录：{data}")
    if not data.exists():
        print("数据目录不存在，已经是初始状态。")
        return 0

    if not args.no_stop:
        run_stop_script()
    else:
        print("[1/3] 跳过停止服务")

    print("[2/3] 清理数据库…")
    db_removed = reset_db(data)
    print("      已删除：" + (", ".join(db_removed) if db_removed else "无（本来就是空的）"))

    print("[3/3] 清理生成物…")
    if args.keep_artifacts:
        print("      已跳过（--keep-artifacts）")
    else:
        removed = reset_artifacts(data)
        preview = ", ".join(removed[:6]) + ("…" if len(removed) > 6 else "")
        print(f"      已删除 {len(removed)} 项：{preview or '无'}")

    # 复查
    leftovers = [p.name for p in data.glob("scanner.db*") if p.exists()]
    print()
    if leftovers:
        print(f"[warn] 仍存在数据库文件：{leftovers}，请确认服务已停止后重试")
        return 1

    print("完成。系统已恢复到初次使用状态（无目标、无任务、无发现）。")
    print("启动：scripts\\start_all.bat")
    print("说明：lab/lab.db 是靶场自身数据，未在清理范围内。")
    return 0


if __name__ == "__main__":
    sys.exit(main())