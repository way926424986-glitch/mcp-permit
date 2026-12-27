"""SQLite audit trail with optional argument capture."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .policy import Decision
from .redaction import Redactor

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    session_id TEXT NOT NULL,
    request_id TEXT,
    tool TEXT NOT NULL,
    decision TEXT NOT NULL,
    rule_id TEXT,
    reason TEXT NOT NULL,
    argument_keys_json TEXT NOT NULL,
    arguments_json TEXT,
    outcome TEXT NOT NULL,
    duration_ms REAL,
    error TEXT,
    approval_id TEXT,
    approval_status TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _request_key(request_id: Any) -> str:
    return json.dumps(request_id, ensure_ascii=False, separators=(",", ":"))


class AuditLog:
    def __init__(
        self,
        path: str | Path,
        *,
        capture_arguments: bool = False,
        redact_keys: tuple[str, ...] = (),
    ) -> None:
        self.path = str(path)
        self.capture_arguments = capture_arguments
        self.redactor = Redactor(redact_keys)
        if self.path != ":memory:":
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(self.path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        with self._lock, self._connection:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.executescript(SCHEMA)
            columns = {
                row["name"]
                for row in self._connection.execute("PRAGMA table_info(events)").fetchall()
            }
            for name in ("approval_id", "approval_status"):
                if name not in columns:
                    self._connection.execute(f"ALTER TABLE events ADD COLUMN {name} TEXT")

    def start_event(
        self,
        *,
        session_id: str,
        request_id: Any,
        tool: str,
        arguments: dict[str, Any],
        decision: Decision,
        outcome: str,
        error: str | None = None,
        approval_id: str | None = None,
        approval_status: str | None = None,
    ) -> int:
        arguments_json = None
        if self.capture_arguments:
            arguments_json = json.dumps(
                self.redactor.value(arguments), ensure_ascii=False, default=str
            )
        safe_error = self.redactor.text(error) if error is not None else None
        with self._lock, self._connection:
            cursor = self._connection.execute(
                """
                INSERT INTO events (
                    timestamp, session_id, request_id, tool, decision, rule_id,
                    reason, argument_keys_json, arguments_json, outcome, error,
                    approval_id, approval_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _now(),
                    session_id,
                    _request_key(request_id) if request_id is not None else None,
                    tool,
                    decision.action,
                    decision.rule_id,
                    decision.reason,
                    json.dumps(sorted(arguments), ensure_ascii=False),
                    arguments_json,
                    outcome,
                    safe_error,
                    approval_id,
                    approval_status,
                ),
            )
            lastrowid = cursor.lastrowid
            if lastrowid is None:
                raise RuntimeError("SQLite did not return an event id")
            return lastrowid

    def finish_event(
        self,
        event_id: int,
        *,
        outcome: str,
        duration_ms: float,
        error: str | None = None,
        approval_status: str | None = None,
    ) -> None:
        safe_error = self.redactor.text(error) if error is not None else None
        with self._lock, self._connection:
            self._connection.execute(
                """
                UPDATE events
                SET outcome = ?, duration_ms = ?, error = ?,
                    approval_status = COALESCE(?, approval_status)
                WHERE id = ?
                """,
                (
                    outcome,
                    round(duration_ms, 2),
                    safe_error,
                    approval_status,
                    event_id,
                ),
            )

    @staticmethod
    def _filter(
        *,
        tool: str | None = None,
        decision: str | None = None,
        outcome: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        parameters: list[Any] = []
        for column, value in (
            ("tool", tool),
            ("decision", decision),
            ("outcome", outcome),
        ):
            if value is not None:
                clauses.append(f"{column} = ?")
                parameters.append(value)
        if since is not None:
            clauses.append("timestamp >= ?")
            parameters.append(since)
        if until is not None:
            clauses.append("timestamp <= ?")
            parameters.append(until)
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", parameters

    def list_events(
        self,
        limit: int = 50,
        *,
        offset: int = 0,
        tool: str | None = None,
        decision: str | None = None,
        outcome: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> list[dict[str, Any]]:
        if limit < 1:
            raise ValueError("limit must be positive")
        if offset < 0:
            raise ValueError("offset cannot be negative")
        where, parameters = self._filter(
            tool=tool,
            decision=decision,
            outcome=outcome,
            since=since,
            until=until,
        )
        with self._lock:
            rows = self._connection.execute(
                f"SELECT * FROM events{where} ORDER BY id DESC LIMIT ? OFFSET ?",
                (*parameters, limit, offset),
            ).fetchall()
        events = []
        for row in rows:
            event = dict(row)
            event["argument_keys"] = json.loads(event.pop("argument_keys_json"))
            raw_arguments = event.pop("arguments_json")
            event["arguments"] = json.loads(raw_arguments) if raw_arguments else None
            if event["request_id"]:
                event["request_id"] = json.loads(event["request_id"])
            events.append(event)
        return events

    def count_events(
        self,
        *,
        tool: str | None = None,
        decision: str | None = None,
        outcome: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> int:
        where, parameters = self._filter(
            tool=tool,
            decision=decision,
            outcome=outcome,
            since=since,
            until=until,
        )
        with self._lock:
            row = self._connection.execute(
                f"SELECT COUNT(*) AS count FROM events{where}", parameters
            ).fetchone()
        return int(row["count"])

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
