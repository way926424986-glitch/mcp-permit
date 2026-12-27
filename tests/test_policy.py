import pytest

from mcppermit.policy import PolicyError, parse_policy


def demo_policy():
    return parse_policy(
        {
            "version": 1,
            "default": "deny",
            "rules": [
                {
                    "id": "block-secrets",
                    "tool": "read_file",
                    "action": "deny",
                    "when": {"path": [".env", "**/.env", "**/.env.*"]},
                },
                {
                    "id": "allow-docs",
                    "tool": "read_file",
                    "action": "allow",
                    "when": {"path": "docs/**"},
                },
                {"id": "search", "tool": "search_*", "action": "allow"},
                {"id": "shell", "tool": "execute_shell", "action": "ask"},
            ],
        }
    )


def test_first_matching_rule_wins():
    policy = demo_policy()
    assert policy.evaluate("read_file", {"path": ".env"}).rule_id == "block-secrets"
    assert policy.evaluate("read_file", {"path": ".env"}).action == "deny"
    assert policy.evaluate("read_file", {"path": "docs/guide.md"}).action == "allow"


def test_unknown_tools_use_default_deny():
    decision = demo_policy().evaluate("delete_repository", {"owner": "me"})
    assert decision.action == "deny"
    assert decision.rule_id is None


def test_tool_globs_and_failed_condition_fall_through():
    policy = demo_policy()
    assert policy.evaluate("search_docs", {"query": "policy"}).rule_id == "search"
    assert policy.evaluate("read_file", {"path": "notes/todo.md"}).action == "deny"
    assert policy.evaluate("read_file", {}).action == "deny"


def test_path_normalization_prevents_parent_and_windows_bypasses():
    policy = demo_policy()
    assert policy.evaluate("read_file", {"path": "docs/../.env"}).action == "deny"
    assert policy.evaluate("read_file", {"path": r"DOCS\..\.ENV"}).action == "deny"
    assert policy.evaluate("read_file", {"path": r"D:\repo\docs\guide.md"}).action == "deny"
    assert policy.evaluate("read_file", {"path": "./docs/guide.md"}).action == "allow"
    assert policy.evaluate("read_file", {"path": "docs/sub/../guide.md"}).action == "allow"


def test_non_string_argument_can_match_globally_but_not_disguise_as_string():
    policy = parse_policy(
        {
            "default": "deny",
            "rules": [
                {
                    "id": "flag",
                    "tool": "configure",
                    "action": "allow",
                    "when": {"force": "true"},
                }
            ],
        }
    )
    assert policy.evaluate("configure", {"force": True}).action == "allow"
    assert policy.evaluate("configure", {"force": {"nested": True}}).action == "deny"


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "mapping"),
        ({"version": 2}, "version 1"),
        ({"default": "maybe"}, "default must be"),
        ({"rules": "bad"}, "rules must be a list"),
        ({"rules": [{"id": "x", "tool": "a", "action": "grant"}]}, "action must be"),
        (
            {
                "rules": [
                    {"id": "x", "tool": "a", "action": "allow"},
                    {"id": "x", "tool": "b", "action": "deny"},
                ]
            },
            "Duplicate",
        ),
        ({"rules": [{"id": "x", "tool": "a", "action": "allow", "argz": {}}]}, "unknown"),
    ],
)
def test_invalid_policies_are_rejected(document, message):
    with pytest.raises(PolicyError, match=message):
        parse_policy(document)
