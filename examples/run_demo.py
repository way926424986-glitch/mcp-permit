"""Run a safe end-to-end demo through the MCP Permit stdio proxy."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    sys.stdout.reconfigure(line_buffering=True)
    server = ROOT / "examples" / "demo_server.py"
    policy = ROOT / "policies" / "demo.yaml"
    db = ROOT / ".mcppermit" / "demo.db"
    command = [
        sys.executable,
        "-m",
        "mcppermit",
        "run",
        "--policy",
        str(policy),
        "--db",
        str(db),
        "--",
        sys.executable,
        str(server),
    ]
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert process.stdin is not None and process.stdout is not None
    next_id = 0

    def request(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        nonlocal next_id
        next_id += 1
        payload = {"jsonrpc": "2.0", "id": next_id, "method": method}
        if params is not None:
            payload["params"] = params
        process.stdin.write(json.dumps(payload).encode("utf-8") + b"\n")
        process.stdin.flush()
        while True:
            line = process.stdout.readline()
            if not line:
                raise RuntimeError("Proxy ended before returning a response")
            response = json.loads(line)
            if response.get("id") == next_id:
                return response

    def call(tool: str, arguments: dict[str, Any]) -> None:
        response = request("tools/call", {"name": tool, "arguments": arguments})
        if "error" in response:
            error = response["error"]
            print(f"BLOCK {tool:14} {arguments} -> {error['message']}")
        else:
            text = response["result"]["content"][0]["text"]
            print(f"ALLOW {tool:14} {arguments} -> {text[:72]}")

    try:
        initialized = request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "mcppermit-demo", "version": "0.1.0"},
            },
        )
        print("Connected to", initialized["result"]["serverInfo"]["name"])
        listed = request("tools/list")
        print("Tools:", ", ".join(tool["name"] for tool in listed["result"]["tools"]))
        call("search_docs", {"query": "policy"})
        call("read_file", {"path": "docs/welcome.md"})
        call("read_file", {"path": ".env"})
        call("read_file", {"path": "docs/../.env"})
        call("execute_shell", {"command": "rm -rf ."})
    finally:
        process.stdin.close()
        return_code = process.wait(timeout=10)
    if return_code != 0:
        raise SystemExit(f"Proxy exited with code {return_code}")
    print("\nAudit log:")
    subprocess.run(
        [
            sys.executable,
            "-m",
            "mcppermit",
            "audit",
            "--db",
            str(db),
            "--limit",
            "5",
        ],
        cwd=ROOT,
        check=True,
    )


if __name__ == "__main__":
    main()
