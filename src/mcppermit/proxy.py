"""Newline-delimited JSON-RPC proxy for MCP over stdio."""

from __future__ import annotations

import contextlib
import json
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, BinaryIO

from .approval import ApprovalManager, ApprovalRequest, ApprovalStateError
from .audit import AuditLog
from .policy import Decision, Policy

DENIED_CODE = -32001
APPROVAL_CODE = -32002
REJECTED_CODE = -32003
EXPIRED_CODE = -32004
APPROVAL_ERROR_CODE = -32005
INVALID_REQUEST_CODE = -32600


@dataclass
class PendingCall:
    event_id: int
    started_at: float


def _request_key(request_id: Any) -> str:
    return json.dumps(request_id, ensure_ascii=False, separators=(",", ":"))


def _error_response(request_id: Any, code: int, message: str, data: dict[str, Any]) -> bytes:
    message_object = {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message, "data": data},
    }
    return (
        json.dumps(message_object, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        + b"\n"
    )


class MCPProxy:
    def __init__(
        self,
        *,
        policy: Policy,
        audit: AuditLog,
        command: list[str],
        approval_mode: str = "deny",
        approval_manager: ApprovalManager | None = None,
        approval_timeout_seconds: float = 60.0,
        input_stream: BinaryIO | None = None,
        output_stream: BinaryIO | None = None,
    ) -> None:
        if not command:
            raise ValueError("An upstream MCP server command is required")
        if approval_mode not in {"allow", "deny"}:
            raise ValueError("approval_mode must be allow or deny")
        if approval_timeout_seconds <= 0:
            raise ValueError("approval_timeout_seconds must be positive")
        self.policy = policy
        self.audit = audit
        self.command = command
        self.approval_mode = approval_mode
        self.approval_manager = approval_manager
        self.approval_timeout_seconds = approval_timeout_seconds
        self.input_stream = input_stream or sys.stdin.buffer
        self.output_stream = output_stream or sys.stdout.buffer
        self.session_id = uuid.uuid4().hex
        self._write_lock = threading.Lock()
        self._upstream_write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[str, PendingCall] = {}
        self._workers_lock = threading.Lock()
        self._workers: set[threading.Thread] = set()
        self._upstream: subprocess.Popen[bytes] | None = None

    def _write_client(self, payload: bytes) -> None:
        with self._write_lock:
            try:
                self.output_stream.write(payload)
                self.output_stream.flush()
            except (BrokenPipeError, OSError):
                pass

    def _forward_upstream(self, payload: bytes) -> bool:
        if self._upstream is None or self._upstream.stdin is None:
            return False
        with self._upstream_write_lock:
            try:
                self._upstream.stdin.write(payload)
                self._upstream.stdin.flush()
                return True
            except (BrokenPipeError, OSError):
                return False

    @staticmethod
    def _normalize_frame(raw: bytes) -> bytes:
        return raw if raw.endswith(b"\n") else raw + b"\n"

    def _record_decision(
        self, request_id: Any, tool: str, arguments: dict[str, Any], decision: Decision
    ) -> int:
        return self.audit.start_event(
            session_id=self.session_id,
            request_id=request_id,
            tool=tool,
            arguments=arguments,
            decision=decision,
            outcome="pending",
        )

    def _finish_blocked(
        self,
        event_id: int,
        request_id: Any,
        tool: str,
        *,
        outcome: str,
        code: int,
        message: str,
        approval_id: str | None = None,
        duration_ms: float = 0,
    ) -> None:
        approval_status = {
            "approval_timeout": "expired",
            "approval_error": "error",
        }.get(outcome, outcome)
        self.audit.finish_event(
            event_id,
            outcome=outcome,
            duration_ms=duration_ms,
            error=message,
            approval_status=approval_status if approval_id else None,
        )
        data: dict[str, Any] = {"tool": tool, "outcome": outcome}
        if approval_id:
            data["approval_id"] = approval_id
        self._write_client(_error_response(request_id, code, message, data))

    def _deny(
        self,
        request_id: Any,
        tool: str,
        arguments: dict[str, Any],
        decision: Decision,
        *,
        approval_required: bool,
    ) -> None:
        outcome = "approval_required" if approval_required else "denied"
        code = APPROVAL_CODE if approval_required else DENIED_CODE
        message = (
            "Tool call requires approval; MCP Permit is running in fail-closed mode"
            if approval_required
            else "Tool call denied by MCP Permit"
        )
        event_id = self.audit.start_event(
            session_id=self.session_id,
            request_id=request_id,
            tool=tool,
            arguments=arguments,
            decision=decision,
            outcome=outcome,
            error=message,
        )
        self.audit.finish_event(event_id, outcome=outcome, duration_ms=0, error=message)
        self._write_client(
            _error_response(
                request_id,
                code,
                message,
                {
                    "tool": tool,
                    "rule": decision.rule_id,
                    "reason": decision.reason,
                    "outcome": outcome,
                },
            )
        )

    def _handle_approval(
        self,
        request_id: Any,
        tool: str,
        arguments: dict[str, Any],
        decision: Decision,
        frame: bytes,
    ) -> bool:
        manager = self.approval_manager
        if manager is None:
            self._deny(
                request_id,
                tool,
                arguments,
                decision,
                approval_required=True,
            )
            return True
        started_at = time.perf_counter()
        try:
            request = manager.create(
                session_id=self.session_id,
                request_id=request_id,
                tool=tool,
                reason=decision.reason,
                timeout_seconds=self.approval_timeout_seconds,
            )
        except Exception:
            event_id = self.audit.start_event(
                session_id=self.session_id,
                request_id=request_id,
                tool=tool,
                arguments=arguments,
                decision=decision,
                outcome="approval_error",
                error="Could not create a durable approval request",
            )
            self._finish_blocked(
                event_id,
                request_id,
                tool,
                outcome="approval_error",
                code=APPROVAL_ERROR_CODE,
                message="Approval service failed; tool call was not forwarded",
            )
            return True
        event_id = self.audit.start_event(
            session_id=self.session_id,
            request_id=request_id,
            tool=tool,
            arguments=arguments,
            decision=decision,
            outcome="approval_pending",
            approval_id=request.id,
            approval_status="pending",
        )
        print(
            f"[mcppermit] approval required: {request.id} for tool '{tool}'. "
            "Run 'mcppermit approvals' in another terminal.",
            file=sys.stderr,
            flush=True,
        )
        worker = threading.Thread(
            target=self._complete_approval,
            args=(manager, request, request_id, event_id, tool, frame, started_at),
            daemon=True,
        )
        with self._workers_lock:
            self._workers.add(worker)
        worker.start()
        return True

    def _complete_approval(
        self,
        manager: ApprovalManager,
        request: ApprovalRequest,
        request_id: Any,
        event_id: int,
        tool: str,
        frame: bytes,
        started_at: float,
    ) -> None:
        try:
            result = manager.wait_for_decision(request.id)
        except Exception:
            self._finish_blocked(
                event_id,
                request_id,
                tool,
                outcome="approval_error",
                code=APPROVAL_ERROR_CODE,
                message="Approval service failed; tool call was not forwarded",
                approval_id=request.id,
                duration_ms=(time.perf_counter() - started_at) * 1000,
            )
            return
        if result.status == "rejected":
            self._finish_blocked(
                event_id,
                request_id,
                tool,
                outcome="rejected",
                code=REJECTED_CODE,
                message="Tool call rejected by the operator",
                approval_id=request.id,
                duration_ms=(time.perf_counter() - started_at) * 1000,
            )
            return
        if result.status != "approved":
            self._finish_blocked(
                event_id,
                request_id,
                tool,
                outcome="approval_timeout",
                code=EXPIRED_CODE,
                message="Approval request expired; tool call was not forwarded",
                approval_id=request.id,
                duration_ms=(time.perf_counter() - started_at) * 1000,
            )
            return
        try:
            manager.consume(request.id)
        except ApprovalStateError as exc:
            expired = "expired" in str(exc).casefold()
            self._finish_blocked(
                event_id,
                request_id,
                tool,
                outcome="approval_timeout" if expired else "approval_error",
                code=EXPIRED_CODE if expired else APPROVAL_ERROR_CODE,
                message=(
                    "Approval expired before use; tool call was not forwarded"
                    if expired
                    else "Approval could not be consumed; tool call was not forwarded"
                ),
                approval_id=request.id,
                duration_ms=(time.perf_counter() - started_at) * 1000,
            )
            return
        except Exception:
            self._finish_blocked(
                event_id,
                request_id,
                tool,
                outcome="approval_error",
                code=APPROVAL_ERROR_CODE,
                message="Approval service failed; tool call was not forwarded",
                approval_id=request.id,
                duration_ms=(time.perf_counter() - started_at) * 1000,
            )
            return
        self.audit.finish_event(
            event_id,
            outcome="approval_pending",
            duration_ms=(time.perf_counter() - started_at) * 1000,
            approval_status="consumed",
        )
        self._forward_allowed_call(
            event_id,
            request_id,
            frame,
            started_at=started_at,
        )

    def _forward_allowed_call(
        self,
        event_id: int,
        request_id: Any,
        frame: bytes,
        *,
        started_at: float | None = None,
    ) -> None:
        if request_id is not None:
            with self._pending_lock:
                self._pending[_request_key(request_id)] = PendingCall(
                    event_id=event_id,
                    started_at=started_at if started_at is not None else time.perf_counter(),
                )
        if not self._forward_upstream(frame):
            if request_id is not None:
                with self._pending_lock:
                    self._pending.pop(_request_key(request_id), None)
            self.audit.finish_event(
                event_id,
                outcome="proxy_error",
                duration_ms=(
                    (time.perf_counter() - started_at) * 1000 if started_at is not None else 0
                ),
                error="Could not forward the call to the upstream MCP server",
            )

    def _handle_client_message(self, raw: bytes) -> bool:
        frame = self._normalize_frame(raw)
        try:
            message = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return self._forward_upstream(frame)
        if isinstance(message, list):
            self._write_client(
                _error_response(
                    None,
                    INVALID_REQUEST_CODE,
                    "JSON-RPC batches are not supported by MCP Permit",
                    {"reason": "Send each MCP request separately so policy applies to every call"},
                )
            )
            return True
        if not isinstance(message, dict) or message.get("method") != "tools/call":
            return self._forward_upstream(frame)

        request_id = message.get("id")
        params = message.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            self._write_client(
                _error_response(
                    request_id,
                    INVALID_REQUEST_CODE,
                    "Invalid tools/call request",
                    {"reason": "params.name must be a string"},
                )
            )
            return True

        tool = params["name"]
        arguments = params.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            self._write_client(
                _error_response(
                    request_id,
                    INVALID_REQUEST_CODE,
                    "Invalid tools/call request",
                    {"reason": "params.arguments must be an object"},
                )
            )
            return True

        decision = self.policy.evaluate(tool, arguments)
        if decision.action == "deny":
            self._deny(
                request_id,
                tool,
                arguments,
                decision,
                approval_required=False,
            )
            return True
        if decision.action == "ask" and self.approval_mode != "allow":
            return self._handle_approval(
                request_id,
                tool,
                arguments,
                decision,
                frame,
            )
        event_id = self._record_decision(request_id, tool, arguments, decision)
        self._forward_allowed_call(event_id, request_id, frame)
        return True

    def _finish_response(self, message: Any) -> None:
        if not isinstance(message, dict) or "id" not in message or "method" in message:
            return
        key = _request_key(message["id"])
        with self._pending_lock:
            pending = self._pending.pop(key, None)
        if pending is None:
            return
        duration_ms = (time.perf_counter() - pending.started_at) * 1000
        error_object = message.get("error")
        if isinstance(error_object, dict):
            error_message = str(error_object.get("message") or "Upstream tool error")
            self.audit.finish_event(
                pending.event_id,
                outcome="error",
                duration_ms=duration_ms,
                error=error_message,
            )
        else:
            self.audit.finish_event(
                pending.event_id,
                outcome="success",
                duration_ms=duration_ms,
            )

    def _read_upstream(self) -> None:
        upstream = self._upstream
        if upstream is None or upstream.stdout is None:
            return
        for raw in iter(upstream.stdout.readline, b""):
            try:
                message = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                message = None
            self._finish_response(message)
            self._write_client(raw)

    def _finish_interrupted(self) -> None:
        with self._pending_lock:
            pending = list(self._pending.values())
            self._pending.clear()
        for call in pending:
            self.audit.finish_event(
                call.event_id,
                outcome="interrupted",
                duration_ms=(time.perf_counter() - call.started_at) * 1000,
                error="The MCP server ended before returning a response",
            )

    def run(self) -> int:
        self._upstream = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
        )
        upstream = self._upstream
        reader = threading.Thread(target=self._read_upstream, daemon=True)
        reader.start()
        try:
            for raw in iter(self.input_stream.readline, b""):
                if not self._handle_client_message(raw):
                    break
        finally:
            with self._workers_lock:
                workers = list(self._workers)
            for worker in workers:
                worker.join()
            if upstream.stdin is not None:
                with contextlib.suppress(OSError):
                    upstream.stdin.close()
            try:
                upstream.wait(timeout=5)
            except subprocess.TimeoutExpired:
                upstream.terminate()
                try:
                    upstream.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    upstream.kill()
            reader.join(timeout=3)
            self._finish_interrupted()
        return upstream.returncode if upstream.returncode is not None else 1
