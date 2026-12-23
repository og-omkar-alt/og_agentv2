from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any

from core.models import AuditRecord


class AuditStore:
    """Thread-safe local SQLite audit log store (WAL mode, zero external egress)."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._closed = False
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _commit(self) -> None:
        self._conn.commit()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    origin TEXT NOT NULL,
                    skill TEXT NOT NULL,
                    action TEXT NOT NULL,
                    tier_used INTEGER NOT NULL,
                    effect TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    target_summary TEXT NOT NULL,
                    llm_tainted INTEGER NOT NULL,
                    latency_ms INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp DESC);"
            )
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS external_review_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    envelope TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    state TEXT NOT NULL
                )
            """)
            self._commit()

    def log_external_review(self, channel: str, destination: str, envelope: str,
                            decision: str, state: str) -> int:
        """Local full review record; credential-like values are scrubbed, body is not truncated."""
        from core.policy_engine import redact_secrets_in_text
        from core.pii_scrubber import scrub_for_index
        scrubbed = scrub_for_index(redact_secrets_in_text(envelope, max_scan_len=128_000), is_ocr=False)
        safe_envelope = "[REDACTED: sensitive government ID or payment card detected]" if scrubbed.is_sensitive_doc else scrubbed.indexed_body
        safe_destination = redact_secrets_in_text(destination, max_scan_len=1024)
        with self._lock:
            if self._closed:
                return -1
            cur = self._conn.execute("INSERT INTO external_review_logs(timestamp,channel,destination,envelope,decision,state) VALUES(?,?,?,?,?,?)",
                (AuditRecord.now_iso(), channel[:80], safe_destination[:256], safe_envelope, decision[:80], state[:120]))
            self._commit()
            return int(cur.lastrowid)

    def recent_external_reviews(self, limit: int = 20) -> list[dict[str, str]]:
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute("SELECT * FROM external_review_logs ORDER BY id DESC LIMIT ?", (max(1, limit),)).fetchall()
        return [dict(row) for row in rows]

    def update_external_review_state(self, review_id: int, decision: str, state: str) -> None:
        with self._lock:
            if self._closed:
                return
            self._conn.execute("UPDATE external_review_logs SET decision=?, state=? WHERE id=?",
                               (decision[:80], state[:120], int(review_id)))
            self._commit()

    def _insert_locked(self, record: AuditRecord) -> int:
        if self._closed:
            return -1
        cur = self._conn.execute(
            """
            INSERT INTO audit_logs (
                timestamp, origin, skill, action, tier_used, effect,
                risk_tier, decision, reason, target_summary, llm_tainted, latency_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.timestamp,
                record.origin,
                record.skill,
                record.action,
                record.tier_used,
                record.effect,
                record.risk_tier,
                record.decision,
                record.reason,
                record.target_summary,
                1 if record.llm_tainted else 0,
                record.latency_ms,
            ),
        )
        self._commit()
        return int(cur.lastrowid)

    def log(self, record: AuditRecord) -> int:
        with self._lock:
            return self._insert_locked(record)

    def log_nowait(self, record: AuditRecord, timeout_sec: float = 0.04) -> int:
        """Strictly time-bounded best-effort audit write for emergency kill-switch paths."""
        budget = max(0.0, float(timeout_sec))
        result_box: list[int] = []

        def _worker() -> None:
            acquired = self._lock.acquire(timeout=budget)
            if not acquired:
                return
            try:
                row_id = self._insert_locked(record)
                result_box.append(row_id)
            except sqlite3.Error:
                pass
            finally:
                self._lock.release()

        t = threading.Thread(target=_worker, name="audit-nowait", daemon=True)
        t.start()
        t.join(timeout=budget)
        if t.is_alive() or not result_box:
            return -1
        return result_box[0]

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                (max(1, limit),),
            ).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def check_fts5_available() -> bool:
        try:
            with sqlite3.connect(":memory:") as probe:
                probe.execute("CREATE VIRTUAL TABLE _fts5_probe USING fts5(content);")
            return True
        except sqlite3.OperationalError:
            return False

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()
