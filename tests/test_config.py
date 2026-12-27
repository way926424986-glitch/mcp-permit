import pytest

from mcppermit.config import (
    ConfigError,
    apply_environment,
    load_config,
    parse_config,
)


def valid_document():
    return {
        "version": 1,
        "default": "deny",
        "rules": [
            {
                "id": "allow-docs",
                "tool": "read_file",
                "action": "allow",
                "when": {"path": ["docs/**"]},
            }
        ],
        "server": {"command": ["demo-server", "--stdio"]},
        "audit": {
            "database": ".state/audit.db",
            "log_arguments": False,
            "redact_keys": ["session"],
        },
        "approval": {
            "enabled": True,
            "timeout_seconds": 30,
            "token_file": ".state/approval.key",
        },
    }


def test_parse_config_resolves_relative_paths_and_preserves_policy(tmp_path):
    config = parse_config(valid_document(), base_dir=tmp_path)
    assert config.policy.evaluate("read_file", {"path": "docs/a.md"}).action == "allow"
    assert config.audit.database == (tmp_path / ".state/audit.db").resolve()
    assert config.approval.token_file == (tmp_path / ".state/approval.key").resolve()
    assert config.server.command == ("demo-server", "--stdio")
    assert config.approval.timeout_seconds == 30


def test_load_toml_config(tmp_path):
    path = tmp_path / "mcppermit.toml"
    path.write_text(
        """
version = 1
default = "deny"

[server]
command = ["python", "-m", "demo_server"]

[audit]
database = ".mcppermit/audit.db"
log_arguments = false
redact_keys = ["session-id"]

[[rules]]
id = "ask-shell"
tool = "execute_shell"
action = "ask"

[approval]
enabled = true
timeout_seconds = 15
token_file = ".mcppermit/approval.key"
""",
        encoding="utf-8",
    )
    config = load_config(path)
    assert config.policy.evaluate("execute_shell", {}).action == "ask"
    assert config.approval.enabled
    assert config.audit.redact_keys == ("session-id",)


def test_environment_overrides_are_typed_and_absolute(tmp_path):
    config = parse_config(valid_document(), base_dir=tmp_path)
    database = tmp_path / "override/audit.db"
    token_file = tmp_path / "override/key.txt"
    result = apply_environment(
        config,
        {
            "MCPPERMIT_DB": str(database),
            "MCPPERMIT_LOG_ARGUMENTS": "yes",
            "MCPPERMIT_REDACT_KEYS": "cookie, session",
            "MCPPERMIT_APPROVAL_ENABLED": "false",
            "MCPPERMIT_APPROVAL_TIMEOUT": "4.5",
            "MCPPERMIT_APPROVAL_TOKEN_FILE": str(token_file),
            "MCPPERMIT_SERVER_COMMAND": '["real-server", "--flag"]',
        },
    )
    assert result.audit.database == database.resolve()
    assert result.audit.log_arguments is True
    assert result.audit.redact_keys == ("cookie", "session")
    assert result.approval.enabled is False
    assert result.approval.timeout_seconds == 4.5
    assert result.approval.token_file == token_file.resolve()
    assert result.server.command == ("real-server", "--flag")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"unknown": True}, "Unknown field"),
        ({"audit": {"log_arguments": "yes"}}, "must be a boolean"),
        ({"approval": {"timeout_seconds": 0}}, "between 0"),
        ({"server": {"command": "one-string"}}, "list of non-empty"),
        ({"rules": [{"id": "x", "tool": "a", "action": "maybe"}]}, "action must be"),
    ],
)
def test_invalid_config_is_rejected(change, message):
    document = valid_document()
    document.update(change)
    with pytest.raises(ConfigError, match=message):
        parse_config(document)


def test_invalid_environment_boolean_fails_closed():
    config = parse_config(valid_document())
    with pytest.raises(ConfigError, match="must be a boolean"):
        apply_environment(config, {"MCPPERMIT_LOG_ARGUMENTS": "sometimes"})
