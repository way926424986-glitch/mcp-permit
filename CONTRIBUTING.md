# Contributing to MCP Permit

Thanks for helping make MCP tool access more explicit, reviewable, and
auditable. Bug reports, documentation fixes, tests, and focused pull requests
are welcome.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

On Windows, activate with `.venv\Scripts\Activate.ps1`.

Before opening a pull request, run:

```bash
ruff check src tests examples
mypy --no-incremental
pytest
python examples/run_demo.py
python -m build
```

The package supports Python 3.10 and newer. Use type annotations for public
functions and keep new code compatible with the declared Python range.

## Security and design constraints

- Fail closed when a policy, approval, or request shape cannot be handled
  safely.
- Never forward an `ask` call before approval has been authenticated and
  consumed.
- Never accept an approval ID as sufficient authentication.
- Keep raw secret values out of logs unless capture is explicit; redact before
  storage.
- Do not describe lexical path matching as filesystem containment.
- Keep the trust boundary and unsupported transports explicit in docs.
- Preserve JSON-RPC frames that do not need modification, including IDs and
  notifications.
- Add a regression test for every proxy, policy, approval, redaction, or audit
  security change.

Open an issue before changing the transport model, rule language, approval
state machine, or trust boundary.

## Pull requests

Keep changes focused. A good pull request explains:

1. the user-visible problem;
2. the chosen behavior and security implications;
3. tests that demonstrate the change;
4. documentation affected by the change.

Do not include real API keys, approval keys, private audit databases, or
personal data in issues, fixtures, screenshots, or commits.

## Tests

Unit tests cover policy evaluation, redaction, configuration, approval state,
and audit storage. Integration tests launch the CLI and the official `mcp`
Python client over real stdio. When changing protocol handling, prefer a real
subprocess regression test over a mock-only test.

## Documentation

Update `README.md`, `README.zh-CN.md`, and the relevant file under `docs/` when
behavior or limitations change. Security claims must describe demonstrated
behavior, not intended future work.

## Conduct and security reports

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report
exploitable vulnerabilities privately according to [SECURITY.md](SECURITY.md),
not through a public issue.
