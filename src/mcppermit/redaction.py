"""Recursive secret redaction for optional audit payloads and error text."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

REDACTED = "[REDACTED]"
_SENSITIVE_KEYS = {
    "accesstoken",
    "apikey",
    "authorization",
    "authtoken",
    "clientsecret",
    "connectionstring",
    "cookie",
    "credential",
    "credentials",
    "databaseurl",
    "idtoken",
    "passwd",
    "password",
    "privatekey",
    "refreshtoken",
    "secret",
    "setcookie",
    "token",
}
_SENSITIVE_SUFFIXES = (
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "credentials",
    "password",
    "passwd",
    "privatekey",
    "secret",
    "token",
)
_SENSITIVE_NAME = (
    r"(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|password|"
    r"passwd|secret|authorization|cookie|private[_-]?key|credential)"
)
_ASSIGNMENT_PATTERN = re.compile(
    rf"(?i)\b({_SENSITIVE_NAME})(\s*[:=]\s*)(?:'[^']*'|\"[^\"]*\"|[^\s,;]+)"
)
_SENSITIVE_HEADER_PATTERN = re.compile(
    r"(?im)^(\s*(?:authorization|cookie|set-cookie|x-api-key)\s*:\s*).+$"
)
_AUTH_SCHEME_PATTERN = re.compile(
    r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+"
)
_URL_CREDENTIAL_PATTERN = re.compile(
    r"(?i)([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"
)
_PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)


def _normalize_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.casefold())


class Redactor:
    def __init__(self, extra_keys: Iterable[str] = ()) -> None:
        self._extra_keys = {item.casefold() for item in extra_keys if item.strip()}

    def _is_sensitive_key(self, key: str) -> bool:
        if key.casefold() in self._extra_keys:
            return True
        normalized = _normalize_key(key)
        return normalized in _SENSITIVE_KEYS or normalized.endswith(_SENSITIVE_SUFFIXES)

    def text(self, value: str) -> str:
        redacted = _PRIVATE_KEY_PATTERN.sub(REDACTED, value)
        redacted = _SENSITIVE_HEADER_PATTERN.sub(rf"\1{REDACTED}", redacted)
        redacted = _URL_CREDENTIAL_PATTERN.sub(rf"\1{REDACTED}@", redacted)
        redacted = _AUTH_SCHEME_PATTERN.sub(rf"\1 {REDACTED}", redacted)
        return _ASSIGNMENT_PATTERN.sub(rf"\1\2{REDACTED}", redacted)

    def value(self, value: Any, *, _seen: set[int] | None = None) -> Any:
        seen = _seen if _seen is not None else set()
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, bytes):
            return REDACTED
        if isinstance(value, Mapping):
            identity = id(value)
            if identity in seen:
                return "[CIRCULAR]"
            seen.add(identity)
            try:
                result: dict[str, Any] = {}
                for raw_key, item in value.items():
                    key = str(raw_key)
                    result[key] = (
                        REDACTED
                        if self._is_sensitive_key(key)
                        else self.value(item, _seen=seen)
                    )
                return result
            finally:
                seen.remove(identity)
        if isinstance(value, (list, tuple, set, frozenset)):
            identity = id(value)
            if identity in seen:
                return "[CIRCULAR]"
            seen.add(identity)
            try:
                return [self.value(item, _seen=seen) for item in value]
            finally:
                seen.remove(identity)
        return self.text(repr(value))
