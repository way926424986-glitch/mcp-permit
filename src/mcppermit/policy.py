"""Declarative, first-match policy evaluation for MCP tool calls."""

from __future__ import annotations

import fnmatch
import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ACTIONS = {"allow", "deny", "ask"}
PATH_LIKE_ARGUMENTS = {
    "path",
    "file",
    "filepath",
    "file_path",
    "directory",
    "cwd",
    "target",
}


class PolicyError(ValueError):
    """Raised when a policy cannot be parsed or validated."""


@dataclass(frozen=True)
class Rule:
    id: str
    tool: str
    action: str
    when: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def matches(self, tool: str, arguments: dict[str, Any]) -> bool:
        if not _matches(tool, self.tool, path_like=False):
            return False
        for key, patterns in self.when.items():
            if key not in arguments:
                return False
            values = arguments[key] if isinstance(arguments[key], list) else [arguments[key]]
            if not values:
                return False
            path_like = key.lower() in PATH_LIKE_ARGUMENTS
            if not all(
                any(_matches(value, pattern, path_like=path_like) for pattern in patterns)
                for value in values
            ):
                return False
        return True


@dataclass(frozen=True)
class Decision:
    action: str
    reason: str
    rule_id: str | None = None


def _stringify(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return ""


def _normalize(value: str, path_like: bool) -> str:
    result = value.replace("\\", "/")
    if path_like:
        result = posixpath.normpath(result)
    return result.casefold() if path_like else result


def _matches(value: Any, pattern: str, *, path_like: bool) -> bool:
    if value is None or isinstance(value, (dict, list, tuple, set)):
        return False
    candidate = _stringify(value)
    if candidate == "" and not isinstance(value, str):
        return False
    normalized_value = _normalize(candidate, path_like)
    normalized_pattern = _normalize(pattern, path_like)
    if path_like:
        while normalized_value.startswith("./"):
            normalized_value = normalized_value[2:]
    return fnmatch.fnmatchcase(normalized_value, normalized_pattern)


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]
    default: str = "deny"
    version: int = 1

    def evaluate(self, tool: str, arguments: dict[str, Any] | None = None) -> Decision:
        actual_arguments = arguments or {}
        for rule in self.rules:
            if rule.matches(tool, actual_arguments):
                if rule.action == "allow":
                    reason = f"Allowed by rule '{rule.id}'."
                elif rule.action == "deny":
                    reason = f"Denied by rule '{rule.id}'."
                else:
                    reason = f"Approval requested by rule '{rule.id}'."
                return Decision(rule.action, reason, rule.id)
        return Decision(self.default, "No policy rule matched; applied the default action.")


def parse_policy(document: Any) -> Policy:
    if not isinstance(document, dict):
        raise PolicyError("Policy root must be a mapping")
    unknown_top_level = set(document) - {"version", "default", "rules"}
    if unknown_top_level:
        names = ", ".join(sorted(unknown_top_level))
        raise PolicyError(f"Unknown top-level field(s): {names}")
    version = document.get("version", 1)
    if version != 1:
        raise PolicyError("Only policy version 1 is supported")
    default = document.get("default", "deny")
    if default not in ACTIONS:
        raise PolicyError("Policy default must be allow, deny, or ask")
    raw_rules = document.get("rules", [])
    if not isinstance(raw_rules, list):
        raise PolicyError("Policy rules must be a list")

    rules: list[Rule] = []
    seen_ids: set[str] = set()
    for index, raw_rule in enumerate(raw_rules, start=1):
        if not isinstance(raw_rule, dict):
            raise PolicyError(f"Rule {index} must be a mapping")
        unknown_fields = set(raw_rule) - {"id", "tool", "action", "when"}
        if unknown_fields:
            names = ", ".join(sorted(unknown_fields))
            raise PolicyError(f"Rule {index} has unknown field(s): {names}")
        rule_id = raw_rule.get("id")
        tool = raw_rule.get("tool")
        action = raw_rule.get("action")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise PolicyError(f"Rule {index} needs a non-empty id")
        if rule_id in seen_ids:
            raise PolicyError(f"Duplicate rule id: {rule_id}")
        if not isinstance(tool, str) or not tool:
            raise PolicyError(f"Rule '{rule_id}' needs a non-empty tool name or pattern")
        if action not in ACTIONS:
            raise PolicyError(f"Rule '{rule_id}' action must be allow, deny, or ask")
        raw_when = raw_rule.get("when", {})
        if raw_when is None:
            raw_when = {}
        if not isinstance(raw_when, dict):
            raise PolicyError(f"Rule '{rule_id}' when must be a mapping")
        when: dict[str, tuple[str, ...]] = {}
        for argument, raw_patterns in raw_when.items():
            if not isinstance(argument, str) or not argument:
                raise PolicyError(f"Rule '{rule_id}' has an invalid argument name")
            patterns = raw_patterns if isinstance(raw_patterns, list) else [raw_patterns]
            if not patterns or not all(isinstance(item, str) for item in patterns):
                raise PolicyError(
                    f"Rule '{rule_id}' argument '{argument}' needs string pattern(s)"
                )
            when[argument] = tuple(patterns)
        rules.append(Rule(rule_id, tool, action, when))
        seen_ids.add(rule_id)
    return Policy(tuple(rules), default, version)


def load_policy(path: str | Path) -> Policy:
    policy_path = Path(path)
    try:
        document = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"Could not read policy '{policy_path}': {exc}") from exc
    except yaml.YAMLError as exc:
        raise PolicyError(f"Policy '{policy_path}' is not valid YAML: {exc}") from exc
    return parse_policy(document)
