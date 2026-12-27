"""Validated TOML configuration with environment overrides."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised on Python 3.10
    import tomli as tomllib

from .policy import Policy, PolicyError, parse_policy


class ConfigError(ValueError):
    """Raised when configuration cannot be loaded or validated."""


@dataclass(frozen=True)
class ServerSettings:
    command: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditSettings:
    database: Path
    log_arguments: bool = False
    redact_keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class ApprovalSettings:
    enabled: bool = False
    timeout_seconds: float = 60.0
    token_file: Path = Path(".mcppermit/approval.key")


@dataclass(frozen=True)
class Config:
    policy: Policy
    server: ServerSettings
    audit: AuditSettings
    approval: ApprovalSettings


def _mapping(value: Any, field: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"'{field}' must be a table")
    return value


def _unknown_fields(document: Mapping[str, Any], allowed: set[str], field: str) -> None:
    unknown = set(document) - allowed
    if unknown:
        names = ", ".join(sorted(unknown))
        raise ConfigError(f"Unknown field(s) in {field}: {names}")


def _path(value: Any, base_dir: Path, field: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"'{field}' must be a non-empty path string")
    path = Path(value).expanduser()
    return path if path.is_absolute() else (base_dir / path).resolve()


def parse_config(document: Mapping[str, Any], *, base_dir: Path | None = None) -> Config:
    root = dict(document)
    _unknown_fields(
        root,
        {"version", "default", "rules", "server", "audit", "approval"},
        "configuration",
    )
    base = (base_dir or Path.cwd()).resolve()
    try:
        policy_document = {
            key: root[key] for key in ("version", "default", "rules") if key in root
        }
        policy = parse_policy(policy_document)
    except PolicyError as exc:
        raise ConfigError(str(exc)) from exc

    raw_server = _mapping(root.get("server"), "server")
    _unknown_fields(raw_server, {"command"}, "server")
    raw_command = raw_server.get("command", [])
    if not isinstance(raw_command, list) or not all(
        isinstance(item, str) and item for item in raw_command
    ):
        raise ConfigError("'server.command' must be a list of non-empty strings")
    server = ServerSettings(tuple(raw_command))

    raw_audit = _mapping(root.get("audit"), "audit")
    _unknown_fields(raw_audit, {"database", "log_arguments", "redact_keys"}, "audit")
    database = _path(
        raw_audit.get("database", ".mcppermit/audit.db"), base, "audit.database"
    )
    log_arguments = raw_audit.get("log_arguments", False)
    if not isinstance(log_arguments, bool):
        raise ConfigError("'audit.log_arguments' must be a boolean")
    raw_redact_keys = raw_audit.get("redact_keys", [])
    if not isinstance(raw_redact_keys, list) or not all(
        isinstance(item, str) and item.strip() for item in raw_redact_keys
    ):
        raise ConfigError("'audit.redact_keys' must be a list of non-empty strings")
    audit = AuditSettings(database, log_arguments, tuple(raw_redact_keys))

    raw_approval = _mapping(root.get("approval"), "approval")
    _unknown_fields(
        raw_approval, {"enabled", "timeout_seconds", "token_file"}, "approval"
    )
    enabled = raw_approval.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("'approval.enabled' must be a boolean")
    timeout = raw_approval.get("timeout_seconds", 60.0)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ConfigError("'approval.timeout_seconds' must be a number")
    if not 0 < float(timeout) <= 86400:
        raise ConfigError("'approval.timeout_seconds' must be between 0 and 86400")
    token_file = _path(
        raw_approval.get("token_file", ".mcppermit/approval.key"),
        base,
        "approval.token_file",
    )
    approval = ApprovalSettings(enabled, float(timeout), token_file)
    return Config(policy, server, audit, approval)


def load_config(path: str | Path) -> Config:
    config_path = Path(path).expanduser().resolve()
    try:
        with config_path.open("rb") as handle:
            document = tomllib.load(handle)
    except OSError as exc:
        raise ConfigError(f"Could not read configuration '{config_path}': {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Configuration '{config_path}' is not valid TOML: {exc}") from exc
    return parse_config(document, base_dir=config_path.parent)


def apply_environment(config: Config, env: Mapping[str, str] | None = None) -> Config:
    values = os.environ if env is None else env
    database = config.audit.database
    if values.get("MCPPERMIT_DB"):
        database = Path(values["MCPPERMIT_DB"]).expanduser().resolve()
    log_arguments = config.audit.log_arguments
    if "MCPPERMIT_LOG_ARGUMENTS" in values:
        raw = values["MCPPERMIT_LOG_ARGUMENTS"].strip().casefold()
        if raw not in {"1", "true", "yes", "on", "0", "false", "no", "off"}:
            raise ConfigError("MCPPERMIT_LOG_ARGUMENTS must be a boolean")
        log_arguments = raw in {"1", "true", "yes", "on"}
    redact_keys = config.audit.redact_keys
    if "MCPPERMIT_REDACT_KEYS" in values:
        redact_keys = tuple(
            item.strip() for item in values["MCPPERMIT_REDACT_KEYS"].split(",") if item.strip()
        )

    approval_enabled = config.approval.enabled
    if "MCPPERMIT_APPROVAL_ENABLED" in values:
        raw = values["MCPPERMIT_APPROVAL_ENABLED"].strip().casefold()
        if raw not in {"1", "true", "yes", "on", "0", "false", "no", "off"}:
            raise ConfigError("MCPPERMIT_APPROVAL_ENABLED must be a boolean")
        approval_enabled = raw in {"1", "true", "yes", "on"}
    approval_timeout = config.approval.timeout_seconds
    if "MCPPERMIT_APPROVAL_TIMEOUT" in values:
        try:
            approval_timeout = float(values["MCPPERMIT_APPROVAL_TIMEOUT"])
        except ValueError as exc:
            raise ConfigError("MCPPERMIT_APPROVAL_TIMEOUT must be a number") from exc
        if not 0 < approval_timeout <= 86400:
            raise ConfigError("MCPPERMIT_APPROVAL_TIMEOUT must be between 0 and 86400")
    approval_token_file = config.approval.token_file
    if values.get("MCPPERMIT_APPROVAL_TOKEN_FILE"):
        approval_token_file = (
            Path(values["MCPPERMIT_APPROVAL_TOKEN_FILE"]).expanduser().resolve()
        )

    command = config.server.command
    if values.get("MCPPERMIT_SERVER_COMMAND"):
        try:
            parsed = json.loads(values["MCPPERMIT_SERVER_COMMAND"])
        except json.JSONDecodeError as exc:
            raise ConfigError("MCPPERMIT_SERVER_COMMAND must be a JSON string array") from exc
        if not isinstance(parsed, list) or not all(
            isinstance(item, str) and item for item in parsed
        ):
            raise ConfigError("MCPPERMIT_SERVER_COMMAND must be a JSON string array")
        command = tuple(parsed)

    return Config(
        policy=config.policy,
        server=ServerSettings(command),
        audit=AuditSettings(database, log_arguments, redact_keys),
        approval=ApprovalSettings(
            approval_enabled, approval_timeout, approval_token_file
        ),
    )
