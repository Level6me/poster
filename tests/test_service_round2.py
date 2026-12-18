"""第二轮服务端审查：service 层高危/中危残留回归测试。

覆盖：
- H3 定时任务两阶段投递：push 前/后崩溃重启不丢任务、不重复通知；旧任务归属默认信箱；failed 清理。
- H5 admin read-all 只清默认信箱，badge_sync 按 owner 分发。
- M8 SSEHub._put 只用公开 API + 锁，关键事件优先保留、并发安全。
- 性能 _publish_owner_scoped 一次聚合，两个 owner 收到各自 unread/channels。
- M9 session epoch / 撤销会话按 exp 过滤与定期清理、is_jti_revoked 线程安全。

运行：.venv/bin/python -m unittest discover -s tests -q
"""
from __future__ import annotations

import concurrent.futures
import json
import queue
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from poster.db import PosterDB
from poster.service import PosterService, SSEHub


class _InlineExecutor:
    """让 sync_delivery=False 的投递也在测试线程内同步完成，便于精确计数。"""

    def submit(self, fn, *args, **kwargs):
        fut: concurrent.futures.Future = concurrent.futures.Future()
        try:
            fut.set_result(fn(*args, **kwargs))
        except BaseException as exc:  # noqa: BLE001 - mirror Future semantics
            fut.set_exception(exc)
        return fut

    def shutdown(self, *args, **kwargs) -> None:
        return None


class _Harness:
    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "svc-round2.db"
        self.db = PosterDB(self.db_path)
        self.deliveries: list[dict] = []
        self._new_service()
        self.default_owner = self.svc.default_owner_key_id()
        self.svc.register_device(
            {
                "name": "round2-device",
                "subscription": {
                    "endpoint": "https://web.push.apple.com/round2-test",
                    "keys": {"p256dh": "round2-p256dh", "auth": "round2-auth"},
                },
            },
            owner_key_id=self.default_owner,
        )

    def _new_service(self) -> None:
        deliveries = self.deliveries

        def spy(**kwargs):
            deliveries.append(kwargs)
            return {"ok": True, "status": 201, "gone": False, "error": ""}

        self.svc = PosterService(
            self.db, start_background=False, web_push_sender=spy, apns_sender=spy
        )
        self.svc._pool = _InlineExecutor()

    def restart(self) -> None:
        """模拟进程重启：shutdown 会关闭 db，重建 DB/service 触发启动恢复逻辑。"""
        self.svc.shutdown()
        self.db = PosterDB(self.db_path)
        self._new_service()

    def close(self) -> None:
        self.svc.shutdown()
        self.tmp.cleanup()

    def insert_task(
        self,
        payload,
        *,
        run_at: float | None = None,
        status: str = "pending",
        created_at: float | None = None,
        last_error: str = "",
    ) -> int:
        raw = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "INSERT INTO scheduled_pushes(payload_json, run_at, status, last_error, created_at) "
                "VALUES (?,?,?,?,?)",
                (
                    raw,
                    time.time() - 1 if run_at is None else run_at,
                    status,
                    last_error,
                    time.time() if created_at is None else created_at,
                ),
            )
            return int(cur.lastrowid)

    def task_row(self, task_id: int):
        with self.db.tx(write=False) as conn:
            return dict(conn.execute(
                "SELECT * FROM scheduled_pushes WHERE id=?", (task_id,)
            ).fetchone())

    def make_due_task(self, title: str = "定时消息") -> int:
        res = self.svc.push({"title": title, "body": "正文", "delay": 100}, sync_delivery=True)
        if not res.get("scheduled"):
            raise AssertionError(f"expected a scheduled push, got {res}")
        task_id = int(res["schedule_id"])
        with self.db.tx(write=True) as conn:
            conn.execute(
                "UPDATE scheduled_pushes SET run_at=? WHERE id=?", (time.time() - 1, task_id)
            )
        return task_id


class _Round2TestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _Harness()

    def tearDown(self) -> None:
        self.h.close()


class TestH3ScheduledReliability(_Round2TestCase):
    def test_crash_before_push_restart_does_not_lose_task(self) -> None:
        task_id = self.h.make_due_task("推送前崩溃")

        # 认领为 processing 后、push 调用前进程崩溃：SystemExit 不被 except Exception 捕获。
        with mock.patch.object(self.h.svc, "push", side_effect=SystemExit("crash before push")):
            with self.assertRaises(SystemExit):
                self.h.svc.process_due_tasks()
        self.assertEqual(self.h.task_row(task_id)["status"], "processing")
        self.assertEqual(len(self.h.deliveries), 0)

        self.h.restart()
        self.assertEqual(self.h.task_row(task_id)["status"], "pending")

        res = self.h.svc.process_due_tasks()
        self.assertEqual(res["dispatched"], 1)
        self.assertEqual(self.h.task_row(task_id)["status"], "sent")
        self.assertEqual(len(self.h.deliveries), 1)  # 任务没有丢
        with self.h.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT card_key FROM messages WHERE card_key LIKE 'sched-%'"
            ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(str(rows[0][0]), f"sched-{task_id}")

    def test_crash_after_push_restart_does_not_renotify(self) -> None:
        task_id = self.h.make_due_task("推送后崩溃")

        # push 已成功投递（消息落库、通知发出），但状态回写 sent 前崩溃。
        real_push = self.h.svc.push

        def crash_after_push(*args, **kwargs):
            real_push(*args, **kwargs)
            raise SystemExit("crash after push")

        with mock.patch.object(self.h.svc, "push", side_effect=crash_after_push):
            with self.assertRaises(SystemExit):
                self.h.svc.process_due_tasks()
        self.assertEqual(self.h.task_row(task_id)["status"], "processing")
        self.assertEqual(len(self.h.deliveries), 1)
        with self.h.db.tx(write=False) as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM messages WHERE card_key=?", (f"sched-{task_id}",)
                ).fetchone()[0],
                1,
            )

        self.h.restart()
        self.assertEqual(self.h.task_row(task_id)["status"], "pending")

        res = self.h.svc.process_due_tasks()
        self.assertEqual(res["dispatched"], 1)
        self.assertEqual(self.h.task_row(task_id)["status"], "sent")
        self.assertEqual(len(self.h.deliveries), 1)  # 幂等跳过，没有第二次通知
        with self.h.db.tx(write=False) as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM messages WHERE card_key=?", (f"sched-{task_id}",)
                ).fetchone()[0],
                1,
            )

    def test_reactivated_injected_task_is_not_renotified(self) -> None:
        task_id = self.h.make_due_task("重放任务")
        self.assertEqual(self.h.svc.process_due_tasks()["dispatched"], 1)
        self.assertEqual(len(self.h.deliveries), 1)

        # 模拟任务被错误地重新放回 pending（运维干预 / 旧数据重放）。
        with self.h.db.tx(write=True) as conn:
            conn.execute("UPDATE scheduled_pushes SET status='pending' WHERE id=?", (task_id,))
        self.assertEqual(self.h.svc.process_due_tasks()["dispatched"], 1)
        self.assertEqual(len(self.h.deliveries), 1)  # 幂等检测阻止第二次通知
        self.assertEqual(self.h.task_row(task_id)["status"], "sent")
        with self.h.db.tx(write=False) as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM messages WHERE card_key=?", (f"sched-{task_id}",)
                ).fetchone()[0],
                1,
            )

    def test_legacy_task_without_owner_routes_to_default_mailbox(self) -> None:
        other = int(self.h.svc.create_push_key("B 信箱")["id"])
        task_id = self.h.insert_task({"title": "旧版任务", "body": "无 meta owner"})

        with self.assertLogs("poster.service", level="WARNING") as logs:
            res = self.h.svc.process_due_tasks()
        self.assertEqual(res["dispatched"], 1)
        self.assertTrue(any("owner_key_id" in line for line in logs.output))
        self.assertEqual(self.h.task_row(task_id)["status"], "sent")

        with self.h.db.tx(write=False) as conn:
            owner = conn.execute(
                "SELECT owner_key_id FROM messages WHERE card_key=?", (f"sched-{task_id}",)
            ).fetchone()[0]
        self.assertEqual(int(owner), self.h.default_owner)
        self.assertEqual(self.h.svc.unread_count(owner_key_id=other), 0)

    def test_failed_and_sent_records_pruned_after_seven_days(self) -> None:
        old = time.time() - 8 * 86400
        old_failed = self.h.insert_task(
            {"title": "旧失败"}, status="failed", created_at=old
        )
        old_sent = self.h.insert_task(
            {"title": "旧成功"}, status="sent", created_at=old
        )
        fresh_failed = self.h.insert_task({"title": "新失败"}, status="failed")

        self.h.svc.process_due_tasks()

        with self.h.db.tx(write=False) as conn:
            remaining = {
                int(r[0])
                for r in conn.execute("SELECT id FROM scheduled_pushes").fetchall()
            }
        self.assertNotIn(old_failed, remaining)
        self.assertNotIn(old_sent, remaining)
        self.assertIn(fresh_failed, remaining)


class TestH5MarkAllRead(_Round2TestCase):
    def test_admin_read_all_only_clears_default_mailbox(self) -> None:
        default_id = self.h.default_owner
        other_id = int(self.h.svc.create_push_key("B 信箱")["id"])
        self.h.svc.upsert_channel({"id": "ch-a", "name": "A 频道"})
        self.h.svc.upsert_channel({"id": "ch-b", "name": "B 频道"})

        self.h.svc.push(
            {"channel": "ch-a", "title": "A1", "body": "x"}, sync_delivery=True,
            owner_key_id=default_id,
        )
        self.h.svc.push(
            {"title": "A2", "body": "x"}, sync_delivery=True, owner_key_id=default_id
        )
        self.h.svc.push(
            {"channel": "ch-b", "title": "B1", "body": "x"}, sync_delivery=True,
            owner_key_id=other_id,
        )
        self.h.svc.push(
            {"title": "B2", "body": "x"}, sync_delivery=True, owner_key_id=other_id
        )
        self.assertEqual(self.h.svc.unread_count(owner_key_id=default_id), 2)
        self.assertEqual(self.h.svc.unread_count(owner_key_id=other_id), 2)

        qa = self.h.svc.hub.subscribe(default_id)
        qb = self.h.svc.hub.subscribe(other_id)
        try:
            res = self.h.svc.mark_all_read()  # owner_key_id=None：admin 全量视图
            self.assertEqual(res["updated"], 2)
            self.assertEqual(self.h.svc.unread_count(owner_key_id=default_id), 0)
            self.assertEqual(self.h.svc.unread_count(owner_key_id=other_id), 2)

            ev_a, data_a = qa.get(timeout=1.0)
            ev_b, data_b = qb.get(timeout=1.0)
            self.assertEqual((ev_a, ev_b), ("badge_sync", "badge_sync"))
            self.assertEqual(data_a["unread"], 0)
            self.assertEqual(data_b["unread"], 2)

            # 各自的 channels 严格隔离：仅包含本信箱可见频道，不泄露其他信箱专属频道名与计数。
            ch_a = {c["id"]: c for c in data_a["channels"]}
            ch_b = {c["id"]: c for c in data_b["channels"]}
            self.assertEqual(ch_a["ch-a"]["unread"], 0)
            self.assertNotIn("ch-b", ch_a)  # 默认信箱不可见 B 信箱专属频道 ch-b
            self.assertEqual(ch_b["ch-b"]["unread"], 1)  # B 信箱未被清空
            self.assertNotIn("ch-a", ch_b)  # B 信箱不可见默认信箱专属频道 ch-a
        finally:
            self.h.svc.hub.unsubscribe(qa)
            self.h.svc.hub.unsubscribe(qb)


class TestM8SSEHubPut(_Round2TestCase):
    @staticmethod
    def _drain(q):
        out = []
        while True:
            try:
                out.append(q.get_nowait())
            except queue.Empty:
                return out

    def test_critical_events_survive_full_queue(self) -> None:
        hub = SSEHub(queue_size=8)
        q = hub.subscribe(1)
        for i in range(8):
            self.assertTrue(SSEHub._put(q, "message_update", {"i": i}))
        self.assertTrue(SSEHub._put(q, "message_delete", {"id": 1}))
        items = self._drain(q)
        events = [ev for ev, _ in items]
        self.assertEqual(len(items), 8)
        self.assertIn("message_delete", events)
        indices = [d.get("i") for ev, d in items if ev == "message_update"]
        self.assertNotIn(0, indices)  # 最旧的 i=0 非关键事件被淘汰
        self.assertEqual(len(indices), 7)

    def test_all_critical_full_queue_drops_oldest_with_warning(self) -> None:
        hub = SSEHub(queue_size=4)
        q = hub.subscribe(1)
        for i in range(4):
            self.assertTrue(SSEHub._put(q, "message_delete", {"i": i}))
        with self.assertLogs("poster.service", level="WARNING") as logs:
            self.assertTrue(SSEHub._put(q, "close", {}))
        self.assertTrue(any("critical" in line for line in logs.output))
        events = [ev for ev, _ in self._drain(q)]
        self.assertEqual(len(events), 4)
        self.assertEqual(events[-1], "close")
        self.assertEqual(events.count("message_delete"), 3)  # 最旧的关键事件被丢

    def test_concurrent_producers_never_corrupt_queue(self) -> None:
        hub = SSEHub(queue_size=8)
        q = hub.subscribe(1)
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                for i in range(30):
                    ev = "message_delete" if i % 10 == 0 else "message_update"
                    SSEHub._put(q, ev, {"worker": idx, "i": i})
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
        # 全关键队列时按设计会记录 warning，这里只抑制日志噪声、不改变行为。
        with mock.patch("poster.service.logger.warning"):
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(errors, [])
        events = [ev for ev, _ in self._drain(q)]
        self.assertLessEqual(len(events), 8)
        self.assertTrue(events)  # 队列始终可用，未被清空或损坏


class TestOwnerScopedPerformance(_Round2TestCase):
    def test_snapshot_matches_per_owner_queries(self) -> None:
        default_id = self.h.default_owner
        other_id = int(self.h.svc.create_push_key("B 信箱")["id"])
        self.h.svc.upsert_channel({"id": "ch-a", "name": "A 频道"})
        self.h.svc.push(
            {"channel": "ch-a", "title": "A1", "body": "x"}, sync_delivery=True,
            owner_key_id=default_id,
        )
        self.h.svc.push(
            {"title": "A2", "body": "x"}, sync_delivery=True, owner_key_id=default_id
        )
        self.h.svc.push(
            {"title": "B1", "body": "x"}, sync_delivery=True, owner_key_id=other_id
        )

        snap = self.h.svc._owner_scoped_snapshot([default_id, other_id])
        self.assertEqual(snap["unread"][default_id], self.h.svc.unread_count(owner_key_id=default_id))
        self.assertEqual(snap["unread"][other_id], self.h.svc.unread_count(owner_key_id=other_id))
        self.assertEqual(snap["admin_unread"], self.h.svc.unread_count())
        for owner in (default_id, other_id):
            got = {c["id"]: c for c in snap["channels"][owner]}
            ref = {c["id"]: c for c in self.h.svc.list_channels(owner_key_id=owner)}
            self.assertEqual(set(got), set(ref))
            for cid in ref:
                for k in ("unread", "total", "live_cards"):
                    self.assertEqual(got[cid][k], ref[cid][k], (owner, cid, k))
        admin_got = {c["id"]: c for c in snap["admin_channels"]}
        admin_ref = {c["id"]: c for c in self.h.svc.list_channels()}
        for cid in admin_ref:
            for k in ("unread", "total", "live_cards"):
                self.assertEqual(admin_got[cid][k], admin_ref[cid][k], (cid, k))

    def test_publish_uses_aggregate_not_per_owner_queries(self) -> None:
        default_id = self.h.default_owner
        other_id = int(self.h.svc.create_push_key("B 信箱")["id"])
        self.h.svc.push(
            {"title": "A 未读"}, sync_delivery=True, owner_key_id=default_id
        )
        self.h.svc.push(
            {"title": "B 未读"}, sync_delivery=True, owner_key_id=other_id
        )
        qa = self.h.svc.hub.subscribe(default_id)
        qb = self.h.svc.hub.subscribe(other_id)
        try:
            with mock.patch.object(
                self.h.svc, "unread_count", wraps=self.h.svc.unread_count
            ) as m_unread, mock.patch.object(
                self.h.svc, "list_channels", wraps=self.h.svc.list_channels
            ) as m_channels:
                self.h.svc._publish_owner_scoped("badge_sync")
            # 不再对每个 owner 各做 unread_count()/list_channels()（2N 次查询）。
            self.assertEqual(m_unread.call_count, 0)
            self.assertEqual(m_channels.call_count, 0)

            ev_a, data_a = qa.get(timeout=1.0)
            ev_b, data_b = qb.get(timeout=1.0)
            self.assertEqual((ev_a, ev_b), ("badge_sync", "badge_sync"))
            self.assertEqual(data_a["unread"], 1)
            self.assertEqual(data_b["unread"], 1)
            self.assertNotEqual(data_a["channels"], [])
            self.assertNotEqual(data_b["channels"], [])
        finally:
            self.h.svc.hub.unsubscribe(qa)
            self.h.svc.hub.unsubscribe(qb)


class TestM9SessionEpochAndRevocation(_Round2TestCase):
    def test_bump_epoch_and_prune_expired_revocations(self) -> None:
        e0 = self.h.svc.session_epoch()
        self.assertEqual(self.h.svc.bump_session_epoch(), e0 + 1)
        self.assertEqual(self.h.svc.session_epoch(), e0 + 1)  # 缓存同步

        self.h.svc.revoke_session_jti("jti-live")
        self.assertTrue(self.h.svc.is_jti_revoked("jti-live"))
        with self.h.db.tx(write=True) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_sessions(jti, revoked_at) VALUES (?,?)",
                ("jti-old", time.time() - 100 * 86400),
            )
        removed = self.h.svc.prune_revoked_sessions()
        self.assertGreaterEqual(removed, 1)
        self.assertFalse(self.h.svc.is_jti_revoked("jti-old"))
        self.assertTrue(self.h.svc.is_jti_revoked("jti-live"))
        with self.h.db.tx(write=False) as conn:
            self.assertIsNone(
                conn.execute("SELECT 1 FROM revoked_sessions WHERE jti='jti-old'").fetchone()
            )

    def test_concurrent_bump_is_monotonic(self) -> None:
        e0 = self.h.svc.session_epoch()
        errors: list[Exception] = []

        def worker() -> None:
            try:
                for _ in range(5):
                    self.h.svc.bump_session_epoch()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.h.svc.session_epoch(), e0 + 20)

    def test_startup_filters_expired_revocations_by_exp(self) -> None:
        # 模拟主线程给 revoked_sessions 增加 exp 列后的 schema。
        with self.h.db.tx(write=True) as conn:
            conn.execute("ALTER TABLE revoked_sessions ADD COLUMN exp REAL NOT NULL DEFAULT 0")
            conn.execute(
                "INSERT INTO revoked_sessions(jti, revoked_at, exp) VALUES (?,?,?)",
                ("jti-expired", time.time(), time.time() - 10),
            )
            conn.execute(
                "INSERT INTO revoked_sessions(jti, revoked_at, exp) VALUES (?,?,?)",
                ("jti-live", time.time(), time.time() + 3600),
            )
        self.h.restart()
        self.assertEqual(self.h.svc._revoked_exp_col, "exp")
        self.assertTrue(self.h.svc.is_jti_revoked("jti-live"))
        self.assertFalse(self.h.svc.is_jti_revoked("jti-expired"))

        self.h.svc.revoke_session_jti("jti-new", exp=time.time() + 3600)
        with self.h.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT exp FROM revoked_sessions WHERE jti='jti-new'"
            ).fetchone()
        self.assertGreater(float(row["exp"]), time.time())

        self.h.svc.prune_revoked_sessions()
        with self.h.db.tx(write=False) as conn:
            self.assertIsNone(
                conn.execute(
                    "SELECT 1 FROM revoked_sessions WHERE jti='jti-expired'"
                ).fetchone()
            )
        self.assertTrue(self.h.svc.is_jti_revoked("jti-live"))

    def test_is_jti_revoked_is_thread_safe(self) -> None:
        self.h.svc.revoke_session_jti("shared-jti")
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                for _ in range(40):
                    if not self.h.svc.is_jti_revoked("shared-jti"):
                        raise AssertionError("lost shared revocation")
                    jti = f"jti-{idx}"
                    self.h.svc.revoke_session_jti(jti)
                    if not self.h.svc.is_jti_revoked(jti):
                        raise AssertionError("lost own revocation")
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
