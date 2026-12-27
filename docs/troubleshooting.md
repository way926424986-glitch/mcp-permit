# Troubleshooting

## `server executable was not found`

`check` searches `PATH` and treats a configured path as a filesystem path. Use
an absolute executable path when the MCP client launches the proxy with a
different working directory:

```toml
[server]
command = ["/absolute/path/to/server", "--stdio"]
```

On Windows, include the executable extension or a launcher that resolves it.

## `Approval token file ... must not be accessible by group or others`

The POSIX key file has overly broad permissions. Restrict it:

```bash
chmod 600 .mcppermit/approval.key
```

On Windows, inspect and restrict the containing directory's ACL for the
operator account. Do not replace the key unless invalidating pending requests
is intended.

## An `ask` call returns `approval_required`

Approval is disabled, or the proxy was started through legacy `run` without an
approval manager. Use `mcppermit start` with `[approval] enabled = true`.

## A pending call expired

The operator did not approve and consume it before `timeout_seconds`. This is a
fail-closed result and the upstream call was not sent. Retry from the client or
increase the timeout deliberately.

## `Approval request ... was not found`

The proxy and approval CLI may be using different databases. Every command
must see the same `audit.database`. Check the resolved path in:

```bash
mcppermit check --config mcppermit.toml
```

Relative TOML paths resolve from the configuration directory. Explicit CLI
paths resolve from the current working directory.

## An approved request cannot be used

Approvals are single use and expire. A consumed, rejected, expired, or
previously decided request cannot be approved again. If the key file was
rotated, pending requests created under the old key cannot be decided with the
new key.

## No approvals appear in the list

`mcppermit approvals` lists pending requests by default. Use `--all` to include
decided, rejected, expired, and consumed rows. Confirm the `--config`, `--db`,
and `--token-file` targets.

## Audit is empty

Only `tools/call` decisions are recorded. Initialization, notifications, tool
listing, and other methods are forwarded without audit events. Confirm you are
querying the same database and that filters or `--offset` do not exclude rows.

## Arguments are missing from audit

Argument value capture is disabled by default. Enable `log_arguments = true`
or pass `--log-arguments` to `start` or legacy `run`. Only the recursively
redacted value is stored; `[REDACTED]` is expected for sensitive fields.

## A real MCP client cannot complete initialization

Confirm the client launches `mcppermit start --config ...`, not the upstream
server directly, and that JSON banners are not printed to stdout. MCP stdio
uses stdout only for protocol frames; diagnostics must go to stderr.

Check that the client supports newline-delimited stdio JSON-RPC and does not
send JSON-RPC batches. MCP Permit intentionally rejects batches.

## The Server still accessed a denied resource

A denied `tools/call` is not forwarded, but the upstream process was already
started and can act outside `tools/call`. Restrict its filesystem/network
permissions with the OS or a container. A lexical path rule is not a sandbox.

## Running diagnostics

```bash
mcppermit --version
mcppermit check --config mcppermit.toml
mcppermit audit --config mcppermit.toml --limit 20
mcppermit approvals --config mcppermit.toml --all
```

For a clean development check:

```bash
python -m pytest
ruff check src tests examples
mypy --no-incremental
```
