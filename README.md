<div align="center">

# MCP Permit

**A fail-closed policy proxy, human approval gate, and local audit trail for MCP tool calls.**

[中文文档](README.zh-CN.md) ·
[Configuration](docs/configuration.md) ·
[Architecture](docs/architecture.md) ·
[Security](docs/security.md)

</div>

MCP Permit sits between an MCP client and an MCP stdio server. It evaluates
each `tools/call`, blocks denied operations before forwarding, optionally waits
for a durable operator approval, and writes a redacted SQLite audit record.

```text
MCP client ── tools/call ──▶ MCP Permit ── allow/approved ──▶ MCP server
                                │
                                ├─ deny/reject/expire ──▶ JSON-RPC error
                                ├─ ask ──▶ single-use operator approval
                                └─ audit ──▶ local SQLite database
```

> Status: **0.2.0 alpha**. The proxy is intended as a practical local guardrail,
> not an operating-system sandbox or a substitute for least-privilege access.

## Quick start

Python 3.10 or newer is required. From a source checkout:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
mcppermit init
mcppermit check
mcppermit start
```

On Windows, activate with `.venv\Scripts\Activate.ps1`.

`init` writes `mcppermit.toml` and a local operator key under
`.mcppermit/approval.key`. The starter configuration launches the bundled safe
simulation server. Replace `server.command` and the example rules with your
real MCP server and policy before using it with sensitive tools.

Try the offline demo:

```bash
python examples/run_demo.py
```

## Configure an MCP client

Point the client at the installed `mcppermit` executable and pass `start` with
an absolute configuration path:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/absolute/path/to/mcppermit",
      "args": [
        "start",
        "--config",
        "/absolute/path/to/mcppermit.toml"
      ]
    }
  }
}
```

The upstream server is configured in TOML:

```toml
version = 1
default = "deny"

[server]
command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"]

[audit]
database = ".mcppermit/audit.db"
log_arguments = false
redact_keys = ["session_id"]

[approval]
enabled = true
timeout_seconds = 60
token_file = ".mcppermit/approval.key"

[[rules]]
id = "block-secret-files"
tool = "read_file"
action = "deny"
when.path = [".env", "**/.env", "**/.env.*", "**/.ssh/**"]

[[rules]]
id = "allow-project-docs"
tool = "read_file"
action = "allow"
when.path = ["docs/**", "README.md"]

[[rules]]
id = "approve-shell"
tool = "execute_shell"
action = "ask"
```

Rules are first-match, and the default action is `deny`. See
[configuration](docs/configuration.md) for all fields, matching semantics, and
environment overrides.

## Human approval

An `ask` rule creates a persistent request with a unique ID. The tool call is
not written to the upstream server until an operator approves it and the proxy
atomically consumes the approval.

In a second terminal:

```bash
mcppermit approvals --config /absolute/path/to/mcppermit.toml
mcppermit approve APPROVAL_ID --config /absolute/path/to/mcppermit.toml
# or
mcppermit reject APPROVAL_ID --config /absolute/path/to/mcppermit.toml
```

The approval ID is an identifier, not a credential. `approve` and `reject` read
the operator key from `approval.token_file`; the key is never accepted as a
command-line argument. Requests are single-use and fail closed after rejection,
expiration, consumption, or an approval-service error. Concurrent pending
calls are tracked independently.

## Audit and export

By default the audit log stores metadata, decision details, outcomes, approval
state, duration, and argument names, but not argument values. With
`log_arguments = true`, values are stored recursively redacted for common
secret fields and text patterns, plus configured `redact_keys`.

```bash
mcppermit audit --config mcppermit.toml --limit 20
mcppermit audit --config mcppermit.toml --decision deny --json
mcppermit audit --config mcppermit.toml --format csv --output audit.csv
mcppermit audit --config mcppermit.toml --limit 100 --offset 100
```

Filters include tool, decision, outcome, and inclusive ISO-8601 time bounds.
The audit distinguishes a policy decision from the upstream result: an allowed
call can still finish as an upstream `error`.

Redaction is best-effort protection, not a guarantee that arbitrary free text
contains no secret. Treat the audit database as sensitive.

## Compatibility and migration

The new configuration and approval workflow use TOML and these commands:

```text
init  check  start  audit  approvals  approve  reject  version
```

The original YAML flow remains available for compatibility:

```bash
mcppermit validate policy.yaml
mcppermit run --policy policy.yaml --db .mcppermit/audit.db -- your-server
```

`run` uses fail-closed `ask` handling unless the explicit legacy flag
`--approval allow` is set. New deployments should use `start`.

## Security boundaries

- MCP Permit protects `tools/call` messages over newline-delimited JSON-RPC
  stdio only. It is not a general MCP reverse proxy or an OS sandbox.
- Non-`tools/call` messages are forwarded. The upstream process starts before
  policy evaluation and may act outside `tools/call`.
- Path matching normalizes separators and `..` lexically. It does not resolve
  symlinks or prove how a server will interpret a value.
- Secret redaction covers nested mappings, lists, common key names, bearer and
  basic values, credentialed URLs, assignments, and private-key blocks. Novel
  secret formats can still be missed.
- Approval protects against accidental reuse and unauthorized approval through
  the CLI workflow. A process with the same OS account that can read the key
  and write the databases is inside the local trust boundary.
- The audit and approval databases are not encrypted. Protect local file
  permissions and the operator key.

Read the complete [security model](docs/security.md) before deploying.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests examples
mypy --no-incremental
pytest
python -m build
```

The test suite includes the official `mcp` Python client over real stdio,
approval concurrency and replay tests, recursive redaction tests, and CLI
subprocess tests.

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and
[CHANGELOG.md](CHANGELOG.md).

## License

[Apache License 2.0](LICENSE)
