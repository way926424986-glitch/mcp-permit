# Architecture

## Scope

MCP Permit is a stdio pass-through for newline-delimited JSON-RPC. It intercepts
only `tools/call` requests. Other messages, including initialization, tool
listing, notifications, and responses, are forwarded to the upstream process.

The design deliberately keeps policy evaluation, approval persistence, and
auditing local and inspectable. It does not operate a hosted control plane or a
web dashboard.

## Request flow

1. The client sends a JSON-RPC frame.
2. The proxy parses it. A JSON-RPC batch is rejected as a unit. A malformed or
   invalid `tools/call` is not forwarded.
3. A valid `tools/call` is evaluated by the first matching rule.
4. `deny` is recorded and answered locally with `-32001`.
5. `allow` is recorded as pending, registered for correlation, and written to
   the upstream process.
6. `ask` with approval enabled creates a persistent approval request and an
   audit event. A dedicated worker waits for the decision. Multiple pending
   calls use separate workers and approval IDs.
7. After an `approved` result, the proxy atomically changes that request to
   `consumed`. Only then does that worker write the original frame upstream.
8. The upstream response is correlated by JSON-RPC request ID. The audit outcome
   changes from pending to `success` or `error`, with measured duration.

JSON-RPC responses may legally return out of request order, so locally produced
errors and upstream responses are correlated by ID rather than arrival order.

## Approval state machine

```text
pending ── approve ──▶ approved ── consume ──▶ consumed
   │
   ├── reject ───────────────────────▶ rejected
   └── deadline ─────▶ expired ◀──── approved before consumption
```

Only `pending` can be decided. Only `approved` can be consumed. The decision and
consume operations use `BEGIN IMMEDIATE` SQLite transactions and conditional
state checks, so a request cannot be approved twice, consumed twice, or reused
by another call.

Each request stores a SHA-256 hash of the operator key used to create it.
`approve` and `reject` compare the configured key's hash with `hmac.compare_digest`
inside the decision transaction. The approval ID alone cannot authenticate a
decision.

The status is durable across proxy restarts, but waiting calls live in memory.
If the proxy exits, its unfinished live call is marked interrupted when the
upstream ends; a later process does not automatically replay it.

## Secret handling

`Redactor` recursively walks mappings, lists, tuples, and sets. Sensitive key
names are replaced wholesale. Text values and upstream error messages are then
checked for bearer/basic credentials, URLs containing credentials, common
secret assignments, and private-key blocks. Cycles become `[CIRCULAR]`, and
bytes are redacted.

Raw argument capture is optional. When enabled, only the redacted result is
serialized into SQLite.

## Audit storage

SQLite runs in WAL mode and uses a thread-safe connection protected by a
re-entrant lock. Each insert or outcome update is transactional. Events include:

- timestamp, session ID, JSON-RPC request ID, tool, decision, rule, and reason;
- argument names, plus optionally redacted argument values;
- outcome, duration, and redacted error text;
- approval ID and status when applicable.

The schema performs an additive migration for the approval columns on existing
0.1 databases. Query commands support ordering, filtering, offset pagination,
JSON, and CSV export. The database is a local audit record, not tamper-evident
remote storage: an account that can write the file can alter it.

## Concurrency and lifecycle

The main thread reads client frames. Upstream stdout is read by a separate
thread. Approval waiters are daemon workers tracked by the proxy; shutdown
waits for them before closing upstream stdin. Writes to the client and upstream
streams have separate locks.

At EOF or shutdown, outstanding forwarded requests become `interrupted`.
Upstream termination escalates from wait to terminate to kill with bounded
timeouts.

## Known architectural limits

- Only stdio with newline-delimited JSON-RPC is supported.
- JSON-RPC batches are rejected rather than decomposed.
- Upstream stderr is inherited and is not redacted by the proxy.
- Tool results and notifications are not inspected or redacted.
- The proxy does not sandbox the upstream child process.
- Approval decisions are made by a separate CLI process against the same local
  databases; the stdio channel has no interactive prompt.
