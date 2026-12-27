# Security model

## Intended use

MCP Permit is a local guardrail against unintended or agent-driven MCP
`tools/call` operations. It makes rules explicit, fails closed when evaluation
or approval cannot complete, and preserves a local record of decisions.

It is not an operating-system sandbox, authentication broker, data-loss
prevention product, or the sole control for high-impact production access.

## Trust boundary

The local OS account, the operator key file, the audit database, the approval
database, the configuration file, and the MCP Permit process are trusted.
A process with equivalent filesystem access can read or change those files,
modify policy, approve requests, or alter the audit record.

Use separate accounts or host-level access controls when an MCP Server is less
trusted than the operator. For containment, run the Server in a restricted
container, VM, or OS sandbox with only the permissions it needs.

## What is enforced

- A `deny` decision is returned locally and is not written to upstream stdin.
- JSON-RPC batches are rejected because a mixed batch could hide a denied call.
- Invalid `tools/call` shapes are rejected before policy evaluation.
- An `ask` call is not forwarded until an authenticated operator approves it and
  the single-use approval is atomically consumed.
- Rejection, expiration, a consumed request, or an approval-service error does
  not forward the call.
- Different pending calls have different IDs and state. Approving one does not
  consume another.
- Approval IDs are identifiers, not secrets or authentication factors.
- Approval authentication uses a locally stored key file and constant-time hash
  comparison. The raw key is not stored in the approval table.
- Configured argument capture is recursively redacted, and upstream error text
  is redacted before audit storage.

## What is not enforced

The upstream process is launched before a policy decision and remains able to
perform work outside `tools/call`: on startup, through another MCP method,
through notifications, or by contacting external systems directly. MCP Permit
does not prevent that work.

Non-`tools/call` messages, upstream responses, tool results, and upstream stderr
pass through. The proxy does not redact model-visible tool output.

Path rules are lexical. They normalize separators and parent segments for a
known set of argument names, but do not resolve symlinks, mounts, server-side
encodings, shell expansion, or application-specific interpretation. Treat a
path rule as a reviewable guardrail, not a filesystem boundary.

Ordinary argument matching is name-based and top-level. A server that reads a
path from a nested object, an alias, or constructed content is outside what the
current rule language can prove.

Redaction recognizes common names and text patterns. An unknown secret format,
an unusual encoding, or a secret embedded in free-form output may remain.
Encrypt or restrict the audit database if stored values are sensitive.

SQLite files are local and unencrypted. WAL mode can leave additional database
files beside the main file. Back up and delete all associated files with the
same care.

## Local key handling

`mcppermit init` creates a random operator key. POSIX deployments reject key
files accessible by group or others. Windows relies on directory ACLs and does
not interpret POSIX mode bits as an access-control guarantee.

Do not put the key in a repository, shell history, chat, or MCP client
configuration. `approve` and `reject` read a file path and do not accept the
key as a command argument. Rotating the file invalidates decisions for pending
requests created with the old key.

## Operational recommendations

1. Start with `default = "deny"` and narrow `allow` rules.
2. Keep `log_arguments = false` unless you need captured values.
3. Protect configuration, key, and database using account permissions.
4. Run the proxy and approval CLI under the same trusted operator account.
5. Restrict the upstream Server with OS/container filesystem and network
   permissions.
6. Review audit exports before sharing because metadata and free-text errors can
   still be sensitive.
7. Treat the current 0.x interfaces as alpha and pin a reviewed version.

## Reporting a vulnerability

Do not open a public issue for an exploitable problem. Follow
[SECURITY.md](../SECURITY.md) and use the repository's private vulnerability
reporting channel with reproduction details, affected version, and impact.
