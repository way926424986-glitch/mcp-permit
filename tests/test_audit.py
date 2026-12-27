from mcppermit.audit import AuditLog
from mcppermit.policy import Decision


def test_audit_records_metadata_without_raw_arguments_by_default():
    with AuditLog(":memory:") as audit:
        event_id = audit.start_event(
            session_id="session-1",
            request_id=7,
            tool="read_file",
            arguments={"path": "docs/guide.md", "token": "do-not-log"},
            decision=Decision("allow", "Allowed by test rule.", "allow-docs"),
            outcome="pending",
        )
        audit.finish_event(event_id, outcome="success", duration_ms=12.345)
        event = audit.list_events()[0]
        assert event["request_id"] == 7
        assert event["outcome"] == "success"
        assert event["duration_ms"] == 12.35
        assert event["argument_keys"] == ["path", "token"]
        assert event["arguments"] is None


def test_audit_can_capture_raw_arguments_when_explicitly_enabled():
    with AuditLog(":memory:", capture_arguments=True) as audit:
        audit.start_event(
            session_id="session-1",
            request_id="abc",
            tool="write_file",
            arguments={"path": "docs/out.md", "content": "hello"},
            decision=Decision("allow", "Allowed.", "write-docs"),
            outcome="pending",
        )
        event = audit.list_events()[0]
        assert event["arguments"] == {"path": "docs/out.md", "content": "hello"}


def test_audit_recursively_redacts_arguments_and_error_text():
    with AuditLog(":memory:", capture_arguments=True, redact_keys={"session_id"}) as audit:
        event_id = audit.start_event(
            session_id="session-1",
            request_id=1,
            tool="write_file",
            arguments={
                "path": "docs/out.md",
                "api_key": "secret-key",
                "session_id": "private-session",
                "nested": {
                    "headers": {"Authorization": "Bearer top-secret"},
                    "labels": ["visible", {"password": "nested-password"}],
                },
            },
            decision=Decision("allow", "Allowed."),
            outcome="pending",
        )
        audit.finish_event(
            event_id,
            outcome="error",
            duration_ms=1,
            error="Bearer upstream-secret failed for password=another-secret",
        )
        event = audit.list_events()[0]

    assert event["arguments"]["path"] == "docs/out.md"
    assert event["arguments"]["api_key"] == "[REDACTED]"
    assert event["arguments"]["session_id"] == "[REDACTED]"
    assert event["arguments"]["nested"]["headers"]["Authorization"] == "[REDACTED]"
    assert event["arguments"]["nested"]["labels"][0] == "visible"
    assert event["arguments"]["nested"]["labels"][1]["password"] == "[REDACTED]"
    assert "secret" not in event["error"].lower()


def test_audit_supports_filters_pagination_and_counts():
    with AuditLog(":memory:") as audit:
        for index in range(3):
            event_id = audit.start_event(
                session_id="session-1",
                request_id=index,
                tool="read_file" if index < 2 else "search_docs",
                arguments={},
                decision=Decision("allow" if index < 2 else "deny", "Test."),
                outcome="pending",
            )
            audit.finish_event(
                event_id,
                outcome="success" if index < 2 else "denied",
                duration_ms=index,
            )

        assert audit.count_events() == 3
        assert audit.count_events(tool="read_file") == 2
        assert [event["request_id"] for event in audit.list_events(1, offset=1)] == [1]
        filtered = audit.list_events(10, decision="deny", outcome="denied")
        assert [event["request_id"] for event in filtered] == [2]
