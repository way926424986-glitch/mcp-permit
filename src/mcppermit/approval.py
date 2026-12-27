"""Durable, single-use approvals protected by a local operator key."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import stat
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


class ApprovalError(RuntimeError):
    """Base class for approval failures."""


class ApprovalNotFoundError(ApprovalError):
    pass


class ApprovalAuthenticationError(ApprovalError):
    pass


class ApprovalStateError(ApprovalError):
    pass


@dataclass(frozen=True)
class ApprovalRequest:
    id: str
    session_id: str
    request_id: str | None
    tool: str
    reason: str
    status: str
    created_at: float
    expires_at: float
    decided_at: float | None = None
    consumed_at: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


APPROVAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    request_id_json TEXT,
    tool TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    decided_at REAL,
    consumed_at REAL,
    operator_token_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, expires_at);
"""
VALID_STATUSES = {
    "pending",
    "approved",
    "rejected",
    "expired",
    "consumed",
}


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _request_json(request_id: Any) -> str | None:
    if request_id is None:
        return None
    return json.dumps(request_id, ensure_ascii=False, separators=(",", ":"))


def create_operator_token(path: str | Path, *, force: bool = False) -> Path:
    token_path = Path(path).expanduser().resolve()
    token_path.parent.mkdir(parents=True, exist_ok=True)
    if token_path.exists() and not force:
        load_operator_token(token_path)
        return token_path
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    descriptor = os.open(token_path, flags, 0o600)
    try:
        os.write(descriptor, (secrets.token_urlsafe(32) + "\n").encode("ascii"))
    finally:
        os.close(descriptor)
    with contextlib.suppress(OSError):
        os.chmod(token_path, stat.S_IRUSR | stat.S_IWUSR)
    return token_path


def load_operator_token(path: str | Path) -> str:
    token_path = Path(path).expanduser().resolve()
    try:
        mode = token_path.stat().st_mode
        if os.name == "posix" and mode & 0o077:
            raise ApprovalError(
                f"Approval token file '{token_path}' must not be accessible by group or others"
            )
        token = token_path.read_text(encoding="ascii").strip()
    except OSError as exc:
        raise ApprovalError(
            f"Could not read approval token file '{token_path}': {exc}"
        ) from exc
    if len(token) < 32:
        raise ApprovalError("Approval token file does not contain a valid operator token")
    return token


class ApprovalManager:
    def __init__(self, database: str | Path, token_file: str | Path) -> None:
        self.path = str(database)
        if self.path != ":memory:":
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self.operator_token_hash = _token_hash(load_operator_token(token_file))
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(APPROVAL_SCHEMA)

    @staticmethod
    def _from_row(row: sqlite3.Row) -> ApprovalRequest:
        return ApprovalRequest(
            id=row["id"],
            session_id=row["session_id"],
            request_id=row["request_id_json"],
            tool=row["tool"],
            reason=row["reason"],
            status=row["status"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            decided_at=row["decided_at"],
            consumed_at=row["consumed_at"],
        )

    def create(
        self,
        *,
        session_id: str,
        request_id: Any,
        tool: str,
        reason: str,
        timeout_seconds: float,
    ) -> ApprovalRequest:
        now = time.time()
        request = ApprovalRequest(
            id=uuid.uuid4().hex,
            session_id=session_id,
            request_id=_request_json(request_id),
            tool=tool,
            reason=reason,
            status="pending",
            created_at=now,
            expires_at=now + timeout_seconds,
        )
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO approvals (
                    id, session_id, request_id_json, tool, reason, status,
                    created_at, expires_at, operator_token_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request.id,
                    request.session_id,
                    request.request_id,
                    request.tool,
                    request.reason,
                    request.status,
                    request.created_at,
                    request.expires_at,
                    self.operator_token_hash,
                ),
            )
        return request

    def _expire_due(self, connection: sqlite3.Connection, now: float) -> None:
        connection.execute(
            """
            UPDATE approvals SET status = 'expired'
            WHERE status = 'pending' AND expires_at <= ?
            """,
            (now,),
        )

    def get(self, approval_id: str) -> ApprovalRequest:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_due(connection, time.time())
            connection.execute("COMMIT")
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        if row is None:
            raise ApprovalNotFoundError(f"Approval request '{approval_id}' was not found")
        return self._from_row(row)

    def list_pending(self, *, include_all: bool = False, limit: int = 100) -> list[ApprovalRequest]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_due(connection, time.time())
            connection.execute("COMMIT")
            if include_all:
                rows = connection.execute(
                    "SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT * FROM approvals WHERE status = 'pending'
                    ORDER BY created_at LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [self._from_row(row) for row in rows]

    def decide(
        self, approval_id: str, operator_token: str, *, decision: str
    ) -> ApprovalRequest:
        if decision not in {"approve", "reject"}:
            raise ApprovalStateError("Decision must be approve or reject")
        supplied_hash = _token_hash(operator_token)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                connection.execute("ROLLBACK")
                raise ApprovalNotFoundError(
                    f"Approval request '{approval_id}' was not found"
                )
            if not hmac.compare_digest(supplied_hash, row["operator_token_hash"]):
                connection.execute("ROLLBACK")
                raise ApprovalAuthenticationError("Invalid operator token")
            now = time.time()
            if row["status"] != "pending":
                connection.execute("COMMIT")
                raise ApprovalStateError(
                    f"Approval request is already {row['status']} and cannot be reused"
                )
            if now >= row["expires_at"]:
                connection.execute(
                    "UPDATE approvals SET status = 'expired' WHERE id = ?", (approval_id,)
                )
                connection.execute("COMMIT")
                raise ApprovalStateError("Approval request has expired")
            new_status = "approved" if decision == "approve" else "rejected"
            connection.execute(
                "UPDATE approvals SET status = ?, decided_at = ? WHERE id = ?",
                (new_status, now, approval_id),
            )
            connection.execute("COMMIT")
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        return self._from_row(row)
    def wait_for_decision(
        self, approval_id: str, *, poll_interval: float = 0.05
    ) -> ApprovalRequest:
        initial = self.get(approval_id)
        deadline = time.monotonic() + max(0.0, initial.expires_at - time.time())
        while True:
            request = self.get(approval_id)
            if request.status != "pending":
                return request
            if time.monotonic() >= deadline:
                with self._connect() as connection:
                    connection.execute(
                        """
                        UPDATE approvals SET status = 'expired'
                        WHERE id = ? AND status = 'pending'
                        """,
                        (approval_id,),
                    )
                return self.get(approval_id)
            time.sleep(poll_interval)

    def consume(self, approval_id: str) -> ApprovalRequest:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                connection.execute("ROLLBACK")
                raise ApprovalNotFoundError(
                    f"Approval request '{approval_id}' was not found"
                )
            if row["status"] != "approved":
                connection.execute("COMMIT")
                raise ApprovalStateError(
                    f"Approval cannot be consumed while its status is {row['status']}"
                )
            now = time.time()
            if now >= row["expires_at"]:
                connection.execute(
                    "UPDATE approvals SET status = 'expired' WHERE id = ?", (approval_id,)
                )
                connection.execute("COMMIT")
                raise ApprovalStateError("Approval request expired before it was consumed")
            connection.execute(
                "UPDATE approvals SET status = 'consumed', consumed_at = ? WHERE id = ?",
                (now, approval_id),
            )
            connection.execute("COMMIT")
            row = connection.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        return self._from_row(row)
