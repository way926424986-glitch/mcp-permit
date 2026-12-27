# Security policy

## Supported versions

MCP Permit is currently 0.x alpha software. Security fixes are developed for
the latest published minor release and the `main` branch; older versions may
need an upgrade to receive a fix.

## Reporting a vulnerability

Do not disclose an exploitable issue in a public GitHub issue, discussion, or
pull request.

Use the repository's private GitHub vulnerability reporting feature. Include:

- affected MCP Permit and Python versions;
- operating system and MCP client/server involved;
- minimal reproduction or configuration;
- expected impact and any required preconditions;
- whether the issue involves policy bypass, secret exposure, approval reuse,
  audit tampering, or process containment.

If private reporting is unavailable in your repository view, contact the
maintainers privately through the repository owner profile before publishing
details. Never include a real operator key, API key, or sensitive audit export.

## Scope

In scope are flaws in the documented trust model that can, for example:

- forward a denied or unapproved `tools/call`;
- reuse or forge an approval through the supported CLI workflow;
- expose an operator key or captured secret in an audit record;
- corrupt or misassociate approval/audit state across concurrent calls;
- bypass batch or request-shape validation;
- make the CLI overwrite or disclose a protected local file unexpectedly.

The following are documented boundaries rather than vulnerabilities by
themselves:

- an upstream process acting outside `tools/call`;
- a local process with equivalent OS permissions reading or modifying keys,
  configuration, or SQLite databases;
- symlink/server-side path interpretation that a lexical rule does not resolve;
- secrets in unknown formats that best-effort redaction does not recognize;
- unredacted tool results or upstream stderr, which are outside interception;
- lack of encryption or remote tamper evidence for the local SQLite files.

Reports that show a documented boundary is materially weaker than described
are still welcome.

## Disclosure process

Maintainers will acknowledge a usable private report, assess severity and
reproduction, coordinate a fix and regression tests, and agree on disclosure
timing with the reporter. Please allow reasonable time for a fix before public
details are published.
