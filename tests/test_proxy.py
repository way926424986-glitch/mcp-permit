import io
import json
import sys
import threading
import time
from pathlib import Path

import pytest

from mcppermit.approval import ApprovalManager, ApprovalStateError, create_operator_token
from mcppermit.audit import AuditLog
from mcppermit.policy import parse_policy
from mcppermit.proxy import (
    APPROVAL_CODE,
    DENIED_CODE,
    EXPIRED_CODE,
    REJECTED_CODE,
    MCPProxy,
)

ROOT = Path(__file__).resolve().parents[1]
DEMO_SERVER = ROOT / "examples" / "demo_server.py"


def demo_policy():
    return parse_policy(
        {
            "default": "deny",
            "rules": [
                {
                    "id": "block-secrets",
                    "tool": "read_file",
                    "action": "deny",
                    "when": {"path": [".env", "**/.env"]},
                },
                {
                    "id": "allow-docs",
                    "tool": "read_file",
                    "action": "allow",
                    "when": {"path": "docs/**"},
                },
                {"id": "search", "tool": "search_docs", "action": "allow"},
                {"id": "shell", "tool": "execute_shell", "action": "ask"},
            ],
        }
    )


def frames(messages):
    return b"".join(
        json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        for message in messages
    )


def test_proxy_allows_forwards_and_blocks_before_upstream():
    incoming = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "search_docs", "arguments": {"query": "policy"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "docs/welcome.md"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": ".env"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "docs/../.env"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "execute_shell", "arguments": {"command": "rm -rf ."}},
        },
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "unknown_tool", "arguments": {}},
        },
    ]
    output = io.BytesIO()
    with AuditLog(":memory:") as audit:
        proxy = MCPProxy(
            policy=demo_policy(),
            audit=audit,
            command=[sys.executable, str(DEMO_SERVER)],
            input_stream=io.BytesIO(frames(incoming)),
            output_stream=output,
        )
        assert proxy.run() == 0
        events = audit.list_events(20)

    responses = {
        item["id"]: item for item in map(json.loads, output.getvalue().splitlines())
    }
    assert responses[1]["result"]["serverInfo"]["name"] == "mcppermit-demo"
    assert responses[2]["result"]["content"][0]["text"] == '["docs/welcome.md", "docs/security.md"]'
    assert "Welcome" in responses[3]["result"]["content"][0]["text"]
    assert responses[4]["error"]["code"] == DENIED_CODE
    assert responses[4]["error"]["data"]["rule"] == "block-secrets"
    assert responses[5]["error"]["code"] == DENIED_CODE
    assert responses[6]["error"]["code"] == APPROVAL_CODE
    assert responses[6]["error"]["data"]["outcome"] == "approval_required"
    assert responses[7]["error"]["code"] == DENIED_CODE

    assert len(events) == 6
    assert all(event["arguments"] is None for event in events)
    by_id = {event["request_id"]: event for event in events}
    assert by_id[2]["outcome"] == "success"
    assert by_id[3]["outcome"] == "success"
    assert by_id[3]["duration_ms"] >= 0
    assert by_id[4]["outcome"] == "denied"
    assert by_id[5]["outcome"] == "denied"
    assert by_id[6]["outcome"] == "approval_required"
    assert by_id[7]["outcome"] == "denied"


def test_blocked_call_is_not_seen_by_upstream(tmp_path):
    marker = tmp_path / "server-was-called"
    server = tmp_path / "marker_server.py"
    server.write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        "for line in sys.stdin.buffer:\n"
        "    message = json.loads(line)\n"
        "    if message.get('method') == 'tools/call':\n"
        "        Path(sys.argv[1]).write_text('called', encoding='utf-8')\n",
        encoding="utf-8",
    )
    policy = parse_policy({"default": "deny"})
    incoming = frames(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "blocked", "arguments": {}},
            }
        ]
    )
    output = io.BytesIO()
    with AuditLog(":memory:") as audit:
        proxy = MCPProxy(
            policy=policy,
            audit=audit,
            command=[sys.executable, str(server), str(marker)],
            input_stream=io.BytesIO(incoming),
            output_stream=output,
        )
        assert proxy.run() == 0
        assert audit.list_events()[0]["outcome"] == "denied"
    assert not marker.exists()
    assert json.loads(output.getvalue())["error"]["code"] == DENIED_CODE


def test_ask_can_be_explicitly_allowed():
    policy = parse_policy(
        {
            "default": "deny",
            "rules": [{"id": "ask-shell", "tool": "execute_shell", "action": "ask"}],
        }
    )
    incoming = frames(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "execute_shell",
                    "arguments": {"command": "echo demo"},
                },
            }
        ]
    )
    output = io.BytesIO()
    with AuditLog(":memory:") as audit:
        proxy = MCPProxy(
            policy=policy,
            audit=audit,
            command=[sys.executable, str(DEMO_SERVER)],
            approval_mode="allow",
            input_stream=io.BytesIO(incoming),
            output_stream=output,
        )
        assert proxy.run() == 0
        event = audit.list_events()[0]
    response = json.loads(output.getvalue())
    assert "Simulated command completed" in response["result"]["content"][0]["text"]
    assert event["decision"] == "ask"
    assert event["outcome"] == "success"


@pytest.mark.parametrize(
    "arguments",
    [None, "not-an-object", []],
)
def test_optional_and_invalid_argument_shapes(arguments):
    policy = parse_policy({"default": "allow"})
    incoming = frames(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "search_docs", "arguments": arguments},
            }
        ]
    )
    output = io.BytesIO()
    with AuditLog(":memory:") as audit:
        proxy = MCPProxy(
            policy=policy,
            audit=audit,
            command=[sys.executable, str(DEMO_SERVER)],
            input_stream=io.BytesIO(incoming),
            output_stream=output,
        )
        assert proxy.run() == 0
    response = json.loads(output.getvalue())
    if arguments is None:
        assert "result" in response
    else:
        assert response["error"]["code"] == -32600


def test_json_rpc_batches_are_rejected_before_they_can_bypass_policy():
    batch = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": ".env"}},
        }
    ]
    incoming = frames([batch])
    output = io.BytesIO()
    with AuditLog(":memory:") as audit:
        proxy = MCPProxy(
            policy=demo_policy(),
            audit=audit,
            command=[sys.executable, str(DEMO_SERVER)],
            input_stream=io.BytesIO(incoming),
            output_stream=output,
        )
        assert proxy.run() == 0
    response = json.loads(output.getvalue())
    assert response["error"]["code"] == -32600
    assert "batches" in response["error"]["message"]


def approval_call():
    return frames(
        [
            {
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {
                    "name": "execute_shell",
                    "arguments": {"command": "echo approved"},
                },
            }
        ]
    )


def approval_proxy(tmp_path, *, timeout=2):
    token_file = create_operator_token(tmp_path / "approval.key")
    database = tmp_path / "audit.db"
    manager = ApprovalManager(database, token_file)
    audit = AuditLog(database)
    marker = tmp_path / "upstream-called"
    server = tmp_path / "marker_server.py"
    server.write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        "for line in sys.stdin.buffer:\n"
        "    message = json.loads(line)\n"
        "    if message.get('method') == 'tools/call':\n"
        "        command = message['params']['arguments']['command']\n"
        "        Path(sys.argv[1]).write_text(command, encoding='utf-8')\n"
        "        response = {'jsonrpc': '2.0', 'id': message['id'], 'result': "
        "{'content': [{'type': 'text', 'text': 'done'}]}}\n"
        "        print(json.dumps(response), flush=True)\n",
        encoding="utf-8",
    )
    output = io.BytesIO()
    proxy = MCPProxy(
        policy=parse_policy(
            {
                "default": "deny",
                "rules": [
                    {"id": "approve-shell", "tool": "execute_shell", "action": "ask"}
                ],
            }
        ),
        audit=audit,
        command=[sys.executable, str(server), str(marker)],
        approval_manager=manager,
        approval_timeout_seconds=timeout,
        input_stream=io.BytesIO(approval_call()),
        output_stream=output,
    )
    return proxy, manager, audit, marker, output, token_file


def wait_for_pending(manager):
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        pending = manager.list_pending()
        if pending:
            return pending[0]
        time.sleep(0.01)
    raise AssertionError("approval request was not created")


def test_proxy_does_not_forward_until_approval_is_consumed(tmp_path):
    proxy, manager, audit, marker, output, token_file = approval_proxy(tmp_path)
    worker = threading.Thread(target=proxy.run)
    worker.start()
    request = wait_for_pending(manager)
    assert not marker.exists()
    token = token_file.read_text(encoding="ascii").strip()
    manager.decide(request.id, token, decision="approve")
    worker.join(timeout=5)
    assert not worker.is_alive()

    assert marker.exists()
    assert json.loads(output.getvalue())["result"]["content"][0]["text"] == "done"
    event = audit.list_events()[0]
    assert event["decision"] == "ask"
    assert event["approval_id"] == request.id
    assert event["approval_status"] == "consumed"
    assert event["outcome"] == "success"
    with pytest.raises(ApprovalStateError):
        manager.consume(request.id)
    audit.close()


@pytest.mark.parametrize(
    ("decision", "code", "outcome", "approval_status"),
    [
        ("reject", REJECTED_CODE, "rejected", "rejected"),
        ("timeout", EXPIRED_CODE, "approval_timeout", "expired"),
    ],
)
def test_rejected_or_expired_call_is_never_forwarded(
    tmp_path, decision, code, outcome, approval_status
):
    proxy, manager, audit, marker, output, token_file = approval_proxy(
        tmp_path, timeout=0.08 if decision == "timeout" else 2
    )
    worker = threading.Thread(target=proxy.run)
    worker.start()
    request = wait_for_pending(manager)
    if decision == "reject":
        manager.decide(
            request.id,
            token_file.read_text(encoding="ascii").strip(),
            decision="reject",
        )
    worker.join(timeout=5)
    assert not worker.is_alive()
    assert not marker.exists()
    response = json.loads(output.getvalue())
    assert response["error"]["code"] == code
    event = audit.list_events()[0]
    assert event["outcome"] == outcome
    assert event["approval_status"] == approval_status
    assert event["arguments"] is None
    audit.close()


def test_concurrent_pending_calls_are_approved_and_forwarded_independently(tmp_path):
    proxy, manager, audit, marker, output, token_file = approval_proxy(tmp_path)
    proxy.input_stream = io.BytesIO(
        frames(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 42,
                    "method": "tools/call",
                    "params": {
                        "name": "execute_shell",
                        "arguments": {"command": "first"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 43,
                    "method": "tools/call",
                    "params": {
                        "name": "execute_shell",
                        "arguments": {"command": "second"},
                    },
                },
            ]
        )
    )
    worker = threading.Thread(target=proxy.run)
    worker.start()
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and len(manager.list_pending()) != 2:
        time.sleep(0.01)
    pending = manager.list_pending()
    assert len(pending) == 2
    assert not marker.exists()
    token = token_file.read_text(encoding="ascii").strip()
    second = next(request for request in pending if request.request_id == "43")
    first = next(request for request in pending if request.request_id == "42")

    manager.decide(second.id, token, decision="approve")
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and not marker.exists():
        time.sleep(0.01)
    assert marker.read_text(encoding="utf-8") == "second"
    assert manager.get(first.id).status == "pending"

    manager.decide(first.id, token, decision="reject")
    worker.join(timeout=5)
    assert not worker.is_alive()
    responses = {
        response["id"]: response for response in map(json.loads, output.getvalue().splitlines())
    }
    assert responses[43]["result"]["content"][0]["text"] == "done"
    assert responses[42]["error"]["code"] == REJECTED_CODE
    events = {event["request_id"]: event for event in audit.list_events(10)}
    assert events[43]["outcome"] == "success"
    assert events[42]["outcome"] == "rejected"
    assert events[42]["approval_id"] == first.id
    audit.close()
