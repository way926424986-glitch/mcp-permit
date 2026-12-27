# Changelog

All notable changes to MCP Permit are documented here. The project follows
[Semantic Versioning](https://semver.org/) intent while remaining alpha.

## [Unreleased]

## [0.2.0] - 2026-12-24

### Added

- TOML configuration with strict validation and relative path resolution.
- `init`, `check`, `start`, version, approval, and enriched audit CLI commands.
- Durable operator approvals with unique IDs, expiration, reject/approve,
  constant-time key verification, and single-use consumption.
- Concurrent pending approvals with independent workers and state.
- Recursive audit redaction for nested mappings, arrays, common secret names,
  credential text, custom keys, and upstream errors.
- Audit filtering, offset pagination, JSON output, CSV export, and file output.
- Official MCP Python client integration test over real stdio.
- CLI subprocess, approval replay/concurrency, and redaction tests.
- Ruff, strict mypy, build checks, issue templates, Dependabot, security policy,
  architecture/configuration/security/troubleshooting docs.
- Apache-2.0 license with an explicit patent grant.

### Changed

- Distribution project name is now `mcp-permit`; import package and primary
  command remain `mcppermit`, with an additional `mcp-permit` entry point.
- Audit outcomes distinguish policy decisions, approval states, and upstream
  success/error.
- Existing 0.1 audit databases receive additive approval columns on open.
- Legacy YAML `run`, `validate`, and explicit auto-allow behavior remain
  available for migration.

### Safety

- `ask` remains fail closed when no approval channel exists.
- Approval is consumed before forwarding and cannot be replayed.
- JSON-RPC batches and invalid call shapes remain blocked before forwarding.

## [0.1.0] - 2026-12-24

### Added

- Initial stdio MCP proxy for `tools/call`.
- First-match YAML policy with `allow`, `deny`, and fail-closed `ask`.
- Lexical path normalization and batch rejection.
- Local SQLite decision audit and safe simulated MCP demo.
- Initial tests, README, contributor guide, license, and CI.
