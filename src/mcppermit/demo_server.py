"""A safe, simulated MCP stdio server bundled for the starter configuration.

It never executes shell commands or reads real files.
"""

from __future__ import annotations

import json
import sys
from typing import Any

DOCUMENTS = {
    "docs/welcome.md": "# Welcome to MCP Permit\n\nEvery tool call can have an explicit policy.",
    "docs/security.md": "# Local security\n\nRun untrusted tool servers behind a reviewed policy.",
}
TOOLS = [
    {
        "name": "search_docs",
        "description": "Search the bundled documentation.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
    {
        "name": "read_file",
        "description": "Read a file from the simulated workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "execute_shell",
        "description": "Simulates a shell tool. No command is ever executed.",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
]


def _text_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "search_docs":
        query = str(arguments.get("query", "")).lower()
        matches = [path for path, text in DOCUMENTS.items() if query in text.lower()]
        return _text_result(json.dumps(matches))
    if name == "read_file":
        path = str(arguments.get("path", "")).replace("\\", "/")
        while path.startswith("./"):
            path = path[2:]
        if path == ".env":
            return _text_result("DEMO_API_KEY=this-is-a-fake-demo-secret")
        if path in DOCUMENTS:
            return _text_result(DOCUMENTS[path])
        return _text_result(f"Simulated file not found: {path}", is_error=True)
    if name == "execute_shell":
        return _text_result("Simulated command completed (nothing was executed).")
    return _text_result(f"Unknown tool: {name}", is_error=True)


def _handle(message: dict[str, Any]) -> dict[str, Any] | None:
    request_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}
    if request_id is None:
        return None
    if method == "initialize":
        result: Any = {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "mcppermit-demo", "version": "0.2.0"},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        result = _call_tool(params.get("name", ""), params.get("arguments") or {})
    else:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main() -> None:
    for raw in sys.stdin.buffer:
        try:
            message = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(message, dict):
            continue
        response = _handle(message)
        if response is not None:
            encoded = json.dumps(response, ensure_ascii=False, separators=(",", ":"))
            sys.stdout.buffer.write(encoded.encode("utf-8") + b"\n")
            sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
