import json
import os
import subprocess
import sys

from mcppermit.approval import ApprovalManager, create_operator_token


def run_cli(*arguments, cwd, env=None, input_bytes=None):
    return subprocess.run(
        [sys.executable, "-m", "mcppermit", *map(str, arguments)],
        cwd=cwd,
        env=env,
        input=input_bytes,
        capture_output=True,
        timeout=15,
    )


def test_init_check_and_version_are_usable_in_a_fresh_directory(tmp_path):
    config = tmp_path / "mcppermit.toml"
    initialized = run_cli("init", "--output", config, cwd=tmp_path)
    assert initialized.returncode == 0, initialized.stderr.decode()
    assert config.exists()
    assert (tmp_path / ".mcppermit" / "approval.key").exists()

    checked = run_cli("check", "--config", config, cwd=tmp_path)
    assert checked.returncode == 0, checked.stderr.decode()
    assert b"default action: deny" in checked.stdout
    assert b"approvals: enabled" in checked.stdout

    version = run_cli("version", cwd=tmp_path)
    assert version.returncode == 0
    assert version.stdout.decode().startswith("mcppermit ")

    refuses_overwrite = run_cli("init", "--output", config, cwd=tmp_path)
    assert refuses_overwrite.returncode == 1


def json_lines(messages):
    return b"".join(
        json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        for message in messages
    )


def test_start_executes_real_proxy_and_audit_cli_filters_exports_and_paginates(tmp_path):
    config = tmp_path / "mcppermit.toml"
    assert run_cli("init", "--output", config, cwd=tmp_path).returncode == 0
    requests = [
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
            "params": {"name": "read_file", "arguments": {"path": ".env"}},
        },
    ]
    started = run_cli(
        "start",
        "--config",
        config,
        cwd=tmp_path,
        input_bytes=json_lines(requests),
    )
    assert started.returncode == 0, started.stderr.decode()
    responses = {
        response["id"]: response for response in map(json.loads, started.stdout.splitlines())
    }
    assert json.loads(responses[2]["result"]["content"][0]["text"]) == [
        "docs/welcome.md",
        "docs/security.md",
    ]
    assert responses[3]["error"]["code"] == -32001

    queried = run_cli(
        "audit",
        "--config",
        config,
        "--limit",
        "1",
        "--offset",
        "1",
        "--json",
        cwd=tmp_path,
    )
    assert queried.returncode == 0, queried.stderr.decode()
    events = json.loads(queried.stdout)
    assert len(events) == 1
    assert events[0]["request_id"] == 2

    denied = run_cli(
        "audit",
        "--config",
        config,
        "--decision",
        "deny",
        "--outcome",
        "denied",
        "--json",
        cwd=tmp_path,
    )
    assert denied.returncode == 0
    assert [event["tool"] for event in json.loads(denied.stdout)] == ["read_file"]

    csv_path = tmp_path / "exports" / "events.csv"
    exported = run_cli(
        "audit",
        "--config",
        config,
        "--format",
        "csv",
        "--output",
        csv_path,
        cwd=tmp_path,
    )
    assert exported.returncode == 0, exported.stderr.decode()
    content = csv_path.read_text(encoding="utf-8")
    assert content.startswith("id,timestamp,session_id,request_id,tool,decision")
    assert "read_file" in content


def test_start_cli_overrides_environment_and_redacts_custom_keys(tmp_path):
    config = tmp_path / "mcppermit.toml"
    assert run_cli("init", "--output", config, cwd=tmp_path).returncode == 0
    config.write_text(
        config.read_text(encoding="utf-8").replace(
            "redact_keys = []", 'redact_keys = ["private_field"]'
        ),
        encoding="utf-8",
    )
    overridden = tmp_path / "cli.db"
    environment = os.environ.copy()
    environment["MCPPERMIT_DB"] = str(tmp_path / "environment.db")
    request = {
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "search_docs",
            "arguments": {"query": "policy", "private_field": "hidden"},
        },
    }
    result = run_cli(
        "start",
        "--config",
        config,
        "--db",
        overridden,
        "--log-arguments",
        cwd=tmp_path,
        env=environment,
        input_bytes=json_lines([request]),
    )
    assert result.returncode == 0, result.stderr.decode()
    assert overridden.exists()
    assert not (tmp_path / "environment.db").exists()

    exported = run_cli("audit", "--db", overridden, "--json", cwd=tmp_path)
    event = json.loads(exported.stdout)[0]
    assert event["arguments"]["query"] == "policy"
    assert event["arguments"]["private_field"] == "[REDACTED]"


def test_approve_cli_requires_key_file_and_updates_request(tmp_path):
    token_file = create_operator_token(tmp_path / "approval.key")
    database = tmp_path / "audit.db"
    manager = ApprovalManager(database, token_file)
    request = manager.create(
        session_id="session",
        request_id=1,
        tool="execute_shell",
        reason="CLI test",
        timeout_seconds=30,
    )
    approved = run_cli(
        "approve",
        "--db",
        database,
        "--token-file",
        token_file,
        request.id,
        cwd=tmp_path,
    )
    assert approved.returncode == 0, approved.stderr.decode()
    assert manager.get(request.id).status == "approved"
