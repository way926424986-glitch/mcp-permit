import asyncio
import subprocess
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

try:
    from mcp.shared.exceptions import MCPError
except ImportError:
    from mcp.shared.exceptions import McpError as MCPError

from mcppermit.audit import AuditLog


def test_official_mcp_sdk_round_trip_and_policy_error(tmp_path):
    config = tmp_path / "mcppermit.toml"
    initialized = subprocess.run(
        [
            sys.executable,
            "-m",
            "mcppermit",
            "init",
            "--output",
            str(config),
        ],
        cwd=tmp_path,
        capture_output=True,
        timeout=15,
    )
    assert initialized.returncode == 0, initialized.stderr.decode()
    transport_log = tmp_path / "transport.stderr"

    async def exercise_client():
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "mcppermit", "start", "--config", str(config)],
            cwd=tmp_path,
        )
        with transport_log.open("w", encoding="utf-8") as error_output:
            async with stdio_client(parameters, errlog=error_output) as (
                read_stream,
                write_stream,
            ), ClientSession(read_stream, write_stream) as session:
                server = await session.initialize()
                server_info = getattr(server, "server_info", None) or server.serverInfo
                assert server_info.name == "mcppermit-demo"
                tools = await session.list_tools()
                assert {tool.name for tool in tools.tools} == {
                    "search_docs",
                    "read_file",
                    "execute_shell",
                }

                allowed = await session.call_tool("search_docs", {"query": "policy"})
                assert "docs/welcome.md" in allowed.content[0].text
                with pytest.raises(MCPError) as blocked:
                    await session.call_tool("read_file", {"path": ".env"})
                assert blocked.value.error.code == -32001

    asyncio.run(exercise_client())
    errors = transport_log.read_text(encoding="utf-8")
    assert "Traceback" not in errors

    with AuditLog(tmp_path / ".mcppermit" / "audit.db") as audit:
        events = audit.list_events(10)
    by_tool = {event["tool"]: event for event in events}
    assert set(by_tool) == {"search_docs", "read_file"}
    assert by_tool["search_docs"]["outcome"] == "success"
    assert by_tool["read_file"]["decision"] == "deny"
    assert by_tool["read_file"]["outcome"] == "denied"
