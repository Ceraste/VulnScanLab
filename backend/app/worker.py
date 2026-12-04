"""独立扫描 Worker：轮询数据库中的 queued 任务，串行执行。

第一版只运行 1 个任务（md 第 2 节 / 4.2）：
- 任务领取通过原子 UPDATE（SQLite 的 rowcount 判断）避免重复执行
- 心跳写回数据库，用于识别中断任务
- 取消请求：将 cancel_requested 转化为取消，保留已有结果
- 长时间网络访问放在事务外；数据库操作保持短事务

使用：python -m app.worker
"""
from __future__ import annotations

import signal
import sys
import threading
import time
from datetime import datetime, timedelta
from typing import Dict, Optional

from sqlalchemy import update

from . import models as orm
from .config import DEFAULT_LIMITS
from .db import SessionLocal, init_db
from .repository import persist_outcome
from .scanner.engine import ScannerEngine
from .scanner.http_client import ScopeLimits


TERMINAL = {"completed", "failed", "cancelled", "interrupted"}


class Worker:
    def __init__(self, poll_interval: float = 1.0, heartbeat_interval: float = 5.0,
                 stale_after_seconds: int = 120) -> None:
        self.poll_interval = poll_interval
        self.heartbeat_interval = heartbeat_interval
        self.stale_after_seconds = stale_after_seconds
        self._stop = threading.Event()
        self._cancel_flag = threading.Event()
        self._current_task_id: Optional[str] = None
        self.cancel_reason = ""
        self._cancel_events: Dict[str, threading.Event] = {}

    # -- 控制 ------------------------------------------------------------
    def stop(self) -> None:
        self._stop.set()
        self._cancel_flag.set()

    def install_signals(self) -> None:
        def handler(signum, frame):  # noqa: ANN001
            print(f"[worker] signal {signum}, stopping after current task...", flush=True)
            self.stop()
        try:
            signal.signal(signal.SIGINT, handler)
            signal.signal(signal.SIGTERM, handler)
        except (ValueError, AttributeError):
            pass

    # -- 主循环 ----------------------------------------------------------
    def run_forever(self) -> None:
        init_db()
        self._recover_stale_tasks()
        print("[worker] started", flush=True)
        while not self._stop.is_set():
            task_id = self._claim_next()
            if not task_id:
                self._stop.wait(self.poll_interval)
                continue
            self._execute(task_id)
        print("[worker] stopped", flush=True)

    def run_once(self) -> bool:
        """执行一个排队任务（用于测试）。返回是否执行了任务。"""
        init_db()
        task_id = self._claim_next()
        if not task_id:
            return False
        self._execute(task_id)
        return True

    # -- 任务领取 --------------------------------------------------------
    def _claim_next(self) -> Optional[str]:
        with SessionLocal() as db:
            row = (db.query(orm.ScanTask)
                     .filter(orm.ScanTask.status == "queued")
                     .order_by(orm.ScanTask.created_at.asc())
                     .first())
            if row is None:
                return None
            result = db.execute(
                update(orm.ScanTask)
                .where(orm.ScanTask.id == row.id, orm.ScanTask.status == "queued")
                .values(status="running", phase="crawl", started_at=datetime.utcnow(),
                        heartbeat_at=datetime.utcnow())
            )
            db.commit()
            if result.rowcount != 1:
                return None
            return row.id

    def _recover_stale_tasks(self) -> None:
        """Worker 异常退出：心跳超时的 running 任务标记为 interrupted。"""
        cutoff = datetime.utcnow() - timedelta(seconds=self.stale_after_seconds)
        with SessionLocal() as db:
            rows = (db.query(orm.ScanTask)
                      .filter(orm.ScanTask.status.in_(["running", "cancel_requested"]))
                      .all())
            changed = 0
            for row in rows:
                hb = row.heartbeat_at or row.started_at or row.created_at
                if hb is not None and hb < cutoff:
                    row.status = "interrupted"
                    row.error = (row.error + "; worker heartbeat lost") if row.error else "worker heartbeat lost"
                    row.finished_at = datetime.utcnow()
                    changed += 1
            if changed:
                db.commit()
                print(f"[worker] recovered {changed} interrupted task(s)", flush=True)

    # -- 取消检查 --------------------------------------------------------
    def _make_cancel_signal(self, task_id: str):
        """取消信号只读内存事件，避免每次发包都查一次 SQLite。

        事件由心跳线程按固定间隔从数据库同步（见 _heartbeat_loop）。
        """
        event = self._cancel_events.setdefault(task_id, threading.Event())

        def check() -> bool:
            if self._cancel_flag.is_set():
                self.cancel_reason = "worker_stop_flag"
                return True
            if event.is_set():
                self.cancel_reason = self.cancel_reason or "api_cancel_requested"
                return True
            return False
        return check

    def _heartbeat_loop(self, task_id: str) -> threading.Event:
        stop = threading.Event()
        cancel_event = self._cancel_events.setdefault(task_id, threading.Event())

        def beat() -> None:
            while not stop.is_set():
                try:
                    with SessionLocal() as db:
                        # 一次连接同时完成：心跳写入 + 取消状态同步
                        row = db.get(orm.ScanTask, task_id)
                        if row is not None and row.status == "cancel_requested":
                            cancel_event.set()
                        db.execute(
                            update(orm.ScanTask)
                            .where(orm.ScanTask.id == task_id)
                            .values(heartbeat_at=datetime.utcnow())
                        )
                        db.commit()
                except Exception as exc:  # noqa: BLE001
                    print(f"[worker] heartbeat error: {exc}", flush=True)
                stop.wait(self.heartbeat_interval)

        thread = threading.Thread(target=beat, daemon=True)
        thread.start()
        return stop

    # -- 执行 ------------------------------------------------------------
    def _execute(self, task_id: str) -> None:
        self._current_task_id = task_id
        self.cancel_reason = ""
        self._cancel_events: Dict[str, threading.Event] = {}
        print(f"[worker] executing task {task_id}", flush=True)
        hb_stop = self._heartbeat_loop(task_id)
        engine: Optional[ScannerEngine] = None
        try:
            with SessionLocal() as db:
                task = db.get(orm.ScanTask, task_id)
                if task is None:
                    return
                target = db.get(orm.Target, task.target_id)
                if target is None:
                    task.status = "failed"
                    task.error = "target missing"
                    task.finished_at = datetime.utcnow()
                    db.commit()
                    return
                limits = dict(DEFAULT_LIMITS)
                limits.update(task.limits or {})
                if target.max_requests_per_second:
                    limits["rate_per_second"] = min(
                        float(limits.get("rate_per_second", 2.0)),
                        float(target.max_requests_per_second),
                    )
                scope = ScopeLimits.from_target(target)
                session_headers = dict(target.session_headers or {})
                modules = list(task.modules or [])
                entry_urls = list(task.entry_urls or [target.base_url])
                inline_templates = list(task.request_templates_inline or [])
                base_url = target.base_url
                target_name = target.name

            def on_progress(payload):
                self._update_progress(task_id, payload)

            engine = ScannerEngine(
                task_id=task_id,
                base_url=base_url,
                target_name=target_name,
                modules=modules,
                entry_urls=entry_urls,
                inline_templates=inline_templates,
                limits=limits,
                scope=scope,
                session_headers=session_headers,
                on_progress=on_progress,
                cancel_signal=self._make_cancel_signal(task_id),
            )
            outcome = engine.run()
            if outcome.status == "cancelled" and self.cancel_reason:
                outcome.errors.append(f"cancelled by: {self.cancel_reason}")

            with SessionLocal() as db:
                task = db.get(orm.ScanTask, task_id)
                if task is None:
                    return
                persist_outcome(db, task, outcome)
                db.commit()
            print(f"[worker] task {task_id} -> {outcome.status} "
                  f"findings={len(outcome.findings)} requests={outcome.request_count} "
                  f"auth={outcome.auth_status} retries={outcome.retry_count} "
                  f"throttled={outcome.throttled_count}", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[worker] task {task_id} failed: {type(exc).__name__}: {exc}", flush=True)
            try:
                with SessionLocal() as db:
                    task = db.get(orm.ScanTask, task_id)
                    if task is not None and task.status not in TERMINAL:
                        task.status = "failed"
                        task.error = f"{type(exc).__name__}: {exc}"[:5000]
                        task.finished_at = datetime.utcnow()
                        db.commit()
            except Exception as inner:  # noqa: BLE001
                print(f"[worker] failed to persist failure: {inner}", flush=True)
        finally:
            if engine is not None:
                engine.close()
            hb_stop.set()
            self._cancel_events.pop(task_id, None)
            self._current_task_id = None

    def _update_progress(self, task_id: str, payload: dict) -> None:
        fields = {}
        for key in ("phase", "input_point_total", "input_point_done", "request_count",
                    "finding_count"):
            if key in payload and payload[key] is not None:
                fields[key] = payload[key]
        if not fields:
            return
        try:
            with SessionLocal() as db:
                db.execute(update(orm.ScanTask).where(orm.ScanTask.id == task_id).values(**fields))
                db.commit()
        except Exception as exc:  # noqa: BLE001
            print(f"[worker] progress update error: {exc}", flush=True)


def main() -> int:
    worker = Worker()
    worker.install_signals()
    worker.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())