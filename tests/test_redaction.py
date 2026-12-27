from mcppermit.redaction import REDACTED, Redactor


def test_recursive_key_redaction_covers_common_and_custom_secret_fields():
    redactor = Redactor(extra_keys={"session_cookie"})
    payload = {
        "path": "docs/guide.md",
        "password": "plain-password",
        "nested": {
            "api_key": "sk-demo",
            "items": [
                {"Authorization": "Bearer abc.def"},
                {"session_cookie": "cookie-value"},
                {"safe": "visible"},
            ],
        },
        "prompt_tokens": 42,
    }
    result = redactor.value(payload)
    assert result["path"] == "docs/guide.md"
    assert result["password"] == REDACTED
    assert result["nested"]["api_key"] == REDACTED
    assert result["nested"]["items"][0]["Authorization"] == REDACTED
    assert result["nested"]["items"][1]["session_cookie"] == REDACTED
    assert result["nested"]["items"][2]["safe"] == "visible"
    assert result["prompt_tokens"] == 42


def test_text_redaction_removes_headers_urls_assignments_and_private_keys():
    redactor = Redactor()
    text = (
        "Authorization: Bearer abc.def_123\n"
        "Basic dXNlcjpwYXNz\n"
        "postgres://admin:super-secret@localhost/database\n"
        "api_key=demo-key password='quoted secret'\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "private material\n"
        "-----END RSA PRIVATE KEY-----"
    )
    result = redactor.text(text)
    assert "abc.def_123" not in result
    assert "dXNlcjpwYXNz" not in result
    assert "super-secret" not in result
    assert "demo-key" not in result
    assert "quoted" not in result
    assert "quoted secret" not in result
    assert "private material" not in result
    assert result.count(REDACTED) >= 5


def test_text_redaction_removes_complete_headers_and_unterminated_private_keys():
    redactor = Redactor()
    text = (
        "Cookie: session=private-cookie; csrf=private-csrf\n"
        "X-API-Key: private-header-key\n"
        "password='two word secret'\n"
        "-----BEGIN PRIVATE KEY-----\n"
        "unterminated key material"
    )
    result = redactor.text(text)
    for secret in (
        "private-cookie",
        "private-csrf",
        "private-header-key",
        "two word secret",
        "unterminated key material",
    ):
        assert secret not in result


def test_redaction_handles_cycles_and_non_json_values_without_crashing():
    redactor = Redactor()
    payload = {"secret": "hidden", "count": 3}
    payload["self"] = payload
    result = redactor.value(payload)
    assert result["secret"] == REDACTED
    assert result["count"] == 3
    assert result["self"] == "[CIRCULAR]"
    assert sorted(redactor.value({1, 2})) == [1, 2]
