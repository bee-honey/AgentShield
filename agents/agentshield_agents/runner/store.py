"""Run records (plan 1.5): one row per agent run, queryable by run, trace or trigger event."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id      TEXT PRIMARY KEY,
    event_id    TEXT UNIQUE,          -- trigger event; makes delivery idempotent
    agent_id    TEXT,
    trigger_type TEXT,
    subject     TEXT,             -- what the run is about: a ticket id, a security event rule, ...
    model       TEXT,
    status      TEXT NOT NULL,        -- running | completed | step_budget | failed
    trace_id    TEXT,
    final_text  TEXT,
    error       TEXT,
    turns       TEXT,
    events      TEXT,
    started_at  TEXT NOT NULL,
    finished_at TEXT
)
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class RunStore:
    def __init__(self, path: str = ":memory:") -> None:
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._db.execute(_SCHEMA)
            cols = {r["name"] for r in self._db.execute("PRAGMA table_info(runs)")}
            if "ticket_id" in cols:  # a store created by the Phase 1 runner
                self._db.execute("ALTER TABLE runs RENAME COLUMN ticket_id TO subject")
                self._db.execute("ALTER TABLE runs ADD COLUMN agent_id TEXT")
                self._db.execute("ALTER TABLE runs ADD COLUMN trigger_type TEXT")
            self._db.commit()

    def start(self, run_id: str, event_id: str, agent_id: str, trigger_type: str, subject: str, model: str) -> bool:
        """Registers a run for a trigger event. Returns False if the event was already seen."""
        with self._lock:
            try:
                self._db.execute(
                    "INSERT INTO runs (run_id, event_id, agent_id, trigger_type, subject, model, status, started_at) "
                    "VALUES (?,?,?,?,?,?, 'running', ?)",
                    (run_id, event_id, agent_id, trigger_type, subject, model, _now()),
                )
                self._db.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def set_trace(self, run_id: str, trace_id: str | None) -> None:
        with self._lock:
            self._db.execute("UPDATE runs SET trace_id = ? WHERE run_id = ?", (trace_id, run_id))
            self._db.commit()

    def finish(self, run_id: str, status: str, *, trace_id: str | None, final_text: str = "",
               turns: list[Any] | None = None, events: list[Any] | None = None, error: str | None = None) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE runs SET status=?, trace_id=?, final_text=?, error=?, turns=?, events=?, finished_at=? WHERE run_id=?",
                (status, trace_id, final_text, error, json.dumps(turns or []), json.dumps(events or []), _now(), run_id),
            )
            self._db.commit()

    def find(self, *, run_id: str | None = None, trace_id: str | None = None, event_id: str | None = None) -> list[dict[str, Any]]:
        where, args = [], []
        for col, val in (("run_id", run_id), ("trace_id", trace_id), ("event_id", event_id)):
            if val:
                where.append(f"{col} = ?")
                args.append(val)
        sql = "SELECT * FROM runs" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY started_at DESC LIMIT 50"
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["turns"] = json.loads(d["turns"] or "[]")
            d["events"] = json.loads(d["events"] or "[]")
            out.append(d)
        return out
