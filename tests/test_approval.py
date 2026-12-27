import threading
import time

import pytest

from mcppermit.approval import (
    ApprovalAuthenticationError,
    ApprovalManager,
    ApprovalStateError,
    create_operator_token,
    load_operator_token,
)


@pytest.fixture
def approval_setup(tmp_path):
    token_file = create_operator_token(tmp_path / "approval.key")
    manager = ApprovalManager(tmp_path / "audit.db", token_file)
    return manager, token_file, load_operator_token(token_file)


def create_request(manager, timeout=30, request_id=1, tool="execute_shell"):
    return manager.create(
        session_id="session-a",
        request_id=request_id,
        tool=tool,
        reason="Approval requested by test.",
        timeout_seconds=timeout,
    )


def test_approval_requires_operator_token_and_can_only_be_consumed_once(approval_setup):
    manager, _, token = approval_setup
    request = create_request(manager)
    assert manager.list_pending()[0].id == request.id
    with pytest.raises(ApprovalAuthenticationError):
        manager.decide(request.id, "wrong-token", decision="approve")
    assert manager.get(request.id).status == "pending"
    approved = manager.decide(request.id, token, decision="approve")
    assert approved.status == "approved"
    with pytest.raises(ApprovalStateError, match="already approved"):
        manager.decide(request.id, token, decision="reject")
    consumed = manager.consume(request.id)
    assert consumed.status == "consumed"
    with pytest.raises(ApprovalStateError, match="consumed"):
        manager.consume(request.id)


def test_rejected_request_is_not_consumable(approval_setup):
    manager, _, token = approval_setup
    request = create_request(manager)
    rejected = manager.decide(request.id, token, decision="reject")
    assert rejected.status == "rejected"
    with pytest.raises(ApprovalStateError, match="rejected"):
        manager.consume(request.id)


def test_expired_request_cannot_be_approved(approval_setup):
    manager, _, token = approval_setup
    request = create_request(manager, timeout=0.02)
    time.sleep(0.04)
    assert manager.get(request.id).status == "expired"
    with pytest.raises(ApprovalStateError, match="expired"):
        manager.decide(request.id, token, decision="approve")


def test_concurrent_requests_are_isolated(approval_setup):
    manager, _, token = approval_setup
    first = create_request(manager, request_id=1, tool="first")
    second = create_request(manager, request_id=2, tool="second")
    result = {}

    def wait_for_first():
        result["request"] = manager.wait_for_decision(first.id, poll_interval=0.01)

    waiter = threading.Thread(target=wait_for_first)
    waiter.start()
    manager.decide(first.id, token, decision="approve")
    waiter.join(timeout=2)
    assert not waiter.is_alive()
    assert result["request"].status == "approved"
    assert result["request"].id == first.id
    assert manager.get(second.id).status == "pending"
    assert manager.consume(first.id).status == "consumed"
    assert manager.get(second.id).status == "pending"


def test_wait_enforces_timeout_and_marks_request_expired(approval_setup):
    manager, _, _ = approval_setup
    request = create_request(manager, timeout=0.03)
    result = manager.wait_for_decision(request.id, poll_interval=0.005)
    assert result.status == "expired"
    assert manager.get(request.id).status == "expired"
