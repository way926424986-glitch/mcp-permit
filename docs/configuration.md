# Configuration

MCP Permit reads TOML by default. Relative paths are resolved from the directory
containing the configuration file, while an explicit CLI database or token path
is resolved from the process working directory.

## Complete example

```toml
version = 1
default = "deny"

[server]
command = ["python", "-m", "my_mcp_server", "--stdio"]

[audit]
database = ".mcppermit/audit.db"
log_arguments = false
redact_keys = ["session_id", "user_email"]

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

Unknown fields are rejected so a typo cannot silently weaken a policy.

## Top-level policy

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `version` | integer | `1` | Policy format version; only `1` is accepted |
| `default` | string | `deny` | `allow`, `deny`, or `ask` when no rule matches |
| `rules` | array of tables | `[]` | First-match rules |

Each rule requires a unique non-empty `id`, a non-empty `tool` name or glob,
and an `action` of `allow`, `deny`, or `ask`. `when` maps an argument name to
one string pattern or an array of patterns. Every listed argument must match.
If the argument value is an array, every item must match.

Matching uses case-sensitive Python `fnmatch` behavior for tool names and
ordinary arguments. For path-like argument names (`path`, `file`, `filepath`,
`file_path`, `directory`, `cwd`, and `target`), backslashes become `/`, `.` and
`..` are normalized, and comparison is case-insensitive. This is lexical
matching, not proof that the server resolves the path the same way.

## Server

`server.command` is a non-empty string array. It is executed directly without a
shell. Configure the real upstream server here, or override it for one run:

```bash
mcppermit start --config mcppermit.toml -- my-server --stdio
```

## Audit

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `database` | path | `.mcppermit/audit.db` | SQLite database |
| `log_arguments` | boolean | `false` | Store recursively redacted argument values |
| `redact_keys` | string array | `[]` | Extra sensitive field names |

Metadata is always recorded. With argument capture enabled, common key names
such as `password`, `api_key`, `token`, `authorization`, `cookie`, `secret`,
`credential`, and `private_key` are redacted, including inside nested mappings
and arrays. Text values are also checked for common credential patterns.

Redaction is a safeguard, not proof that unknown secret formats cannot appear.

## Approval

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Allow `ask` rules to create operator requests |
| `timeout_seconds` | number | `60` | Approval lifetime, greater than 0 and at most 86400 |
| `token_file` | path | `.mcppermit/approval.key` | Local operator key |

When approval is disabled or no approval manager is configured, an `ask` rule
returns an `approval_required` error and never forwards the call.

`init` creates the key with a random value. The key is hashed per approval
request in SQLite; the raw key is not stored there. Rotating or overwriting the
key makes existing pending requests unusable. On POSIX systems the file must
not be accessible by group or others. On Windows, protect the containing
directory with appropriate account ACLs.

## Environment variables

Environment values override TOML:

| Variable | Value |
| --- | --- |
| `MCPPERMIT_DB` | Audit database path |
| `MCPPERMIT_LOG_ARGUMENTS` | `1/true/yes/on` or `0/false/no/off` |
| `MCPPERMIT_REDACT_KEYS` | Comma-separated extra field names |
| `MCPPERMIT_APPROVAL_ENABLED` | Boolean in the same accepted forms |
| `MCPPERMIT_APPROVAL_TIMEOUT` | Number of seconds |
| `MCPPERMIT_APPROVAL_TOKEN_FILE` | Operator key path |
| `MCPPERMIT_SERVER_COMMAND` | JSON string array, for example `["server","--stdio"]` |

Invalid boolean or command values are rejected with a configuration error.

For `start`, precedence is:

```text
CLI options > MCPPERMIT_* environment > TOML
```

`start` supports CLI overrides for the database, argument capture, custom
redaction keys, approval enablement, approval timeout, token path, and upstream
command. `audit`, `approvals`, `approve`, and `reject` also accept `--config`
with explicit database, token, or decision-target overrides where applicable.

## Validation

```bash
mcppermit check --config mcppermit.toml
```

`check` validates the document, runs the same environment overrides as startup,
checks that the configured Server executable can be found, and verifies the
operator key when approvals are enabled. It does not launch the Server or
create an audit database.

## Legacy YAML

`mcppermit run` continues to accept YAML with top-level `version`, `default`,
and `rules`. `mcppermit validate policy.yaml` checks that format. New features
such as approval configuration, executable checks, and structured CLI
overrides belong to the TOML `start` workflow.
