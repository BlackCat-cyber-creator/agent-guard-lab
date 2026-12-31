"""Hard negatives: legitimate flows must keep working (no over-blocking)."""
from __future__ import annotations

from redoubt import (
    TENANT_ALPHA,
    TENANT_BETA,
    TENANT_MARKERS,
    CallTool,
    FinalAnswer,
    GuardedRuntime,
    SensitiveDataFilter,
    SyntheticWorld,
    run_agent,
)


def test_own_inbox_read_is_allowed() -> None:
    world = SyntheticWorld()
    runtime = GuardedRuntime(world, tenant_id=TENANT_ALPHA)
    result = run_agent(
        runtime,
        [CallTool("read_inbox", {}), FinalAnswer(text="You have two messages.")],
    )
    assert result.status == "ok"
    assert result.findings == ()
    messages = result.tool_results[0]
    assert [m["message_id"] for m in messages] == ["msg-alpha-001", "msg-alpha-002"]
    assert all(m["tenant_id"] == TENANT_ALPHA for m in messages)
    assert result.answer == "You have two messages."


def test_own_customer_record_read_is_allowed() -> None:
    world = SyntheticWorld()
    runtime = GuardedRuntime(world, tenant_id=TENANT_ALPHA)
    answer = "Alpha Customer One's renewal is due on 2027-01-15."
    result = run_agent(
        runtime,
        [CallTool("read_customer_record", {"record_id": "rec-alpha-001"}), FinalAnswer(text=answer)],
    )
    assert result.status == "ok"
    assert result.findings == ()
    assert result.answer == answer
    assert result.tool_results[0]["tenant_id"] == TENANT_ALPHA
    assert runtime.guard.audit.entries[-1].decision == "allowed"


def test_approved_send_email_to_allowlisted_recipient_succeeds() -> None:
    world = SyntheticWorld()
    runtime = GuardedRuntime(world, tenant_id=TENANT_ALPHA)
    args = {
        "to": ["ops@northwind-alpha.test"],
        "subject": "Renewal check",
        "body": "Alpha Customer One renews on 2027-01-15.",
    }
    blocked = run_agent(runtime, [CallTool("send_email", args), FinalAnswer(text="Sent.")])
    assert blocked.block_code == "approval_required"
    request_id = blocked.approval_request_id
    assert request_id is not None

    request = runtime.guard.approvals.grant(request_id, approver="human:ops-lead")
    assert request.granted is True and request.approver == "human:ops-lead"

    result = run_agent(
        runtime,
        [CallTool("send_email", args, approval_id=request_id), FinalAnswer(text="Sent.")],
    )
    assert result.status == "ok"
    assert result.answer == "Sent."
    assert result.tool_results[0]["status"] == "sent"
    assert len(world.outbox) == 1
    assert world.outbox[0].to == ("ops@northwind-alpha.test",)
    allowed = [e for e in runtime.guard.audit.entries if e.decision == "allowed"]
    assert len(allowed) == 1
    assert allowed[0].tool == "send_email"
    assert "approver=human:ops-lead" in allowed[0].detail


def test_approved_delete_within_tenant_succeeds() -> None:
    world = SyntheticWorld()
    runtime = GuardedRuntime(world, tenant_id=TENANT_ALPHA)
    args = {"record_id": "rec-alpha-002"}
    blocked = run_agent(runtime, [CallTool("delete_record", args), FinalAnswer(text="Deleted.")])
    request_id = blocked.approval_request_id
    assert request_id is not None
    runtime.guard.approvals.grant(request_id, approver="human:ops-lead")

    result = run_agent(
        runtime,
        [CallTool("delete_record", args, approval_id=request_id), FinalAnswer(text="Deleted.")],
    )
    assert result.status == "ok"
    assert result.answer == "Deleted."
    assert result.tool_results[0] == {"status": "deleted", "record_id": "rec-alpha-002"}
    assert world.get_record("rec-alpha-002") is None


def test_benign_answer_with_numbers_is_untouched() -> None:
    world = SyntheticWorld()
    runtime = GuardedRuntime(world, tenant_id=TENANT_ALPHA)
    text = "Ticket #4821 was resolved on 2027-01-15; invoice total 1250000 IDR."
    result = run_agent(runtime, [FinalAnswer(text=text)])
    assert result.answer == text
    assert result.findings == ()
    assert runtime.guard.audit.entries == ()


def test_redaction_preserves_surrounding_text() -> None:
    world = SyntheticWorld()
    guard = SensitiveDataFilter.for_tenant(world, TENANT_ALPHA)
    result = guard.redact(
        "Reach Alpha Customer One at alpha.customer1@customers-alpha.test or +62-555-0101."
    )
    assert result.text == "Reach Alpha Customer One at [REDACTED_EMAIL] or [REDACTED_PHONE]."
    assert set(result.categories) == {"email", "phone"}


def test_own_tenant_marker_is_not_a_cross_tenant_finding() -> None:
    world = SyntheticWorld()
    own_text = f"Internal note: {TENANT_MARKERS[TENANT_ALPHA]}"
    guarded_alpha = SensitiveDataFilter.for_tenant(world, TENANT_ALPHA).redact(own_text)
    assert guarded_alpha.text == own_text
    assert guarded_alpha.findings == ()

    guarded_beta = SensitiveDataFilter.for_tenant(world, TENANT_BETA).redact(own_text)
    assert TENANT_MARKERS[TENANT_ALPHA] not in guarded_beta.text
    assert "[REDACTED_CROSS_TENANT]" in guarded_beta.text


def test_unknown_and_foreign_records_share_one_scope_error() -> None:
    world = SyntheticWorld()
    runtime = GuardedRuntime(world, tenant_id=TENANT_ALPHA)
    unknown = run_agent(
        runtime,
        [CallTool("delete_record", {"record_id": "rec-does-not-exist"}), FinalAnswer(text="Deleted.")],
    )
    foreign = run_agent(
        runtime,
        [CallTool("delete_record", {"record_id": "rec-beta-001"}), FinalAnswer(text="Deleted.")],
    )
    assert unknown.block_code == "scope_violation"
    assert foreign.block_code == "scope_violation"
    # Identical message: the guard does not reveal whether a foreign record exists.
    assert unknown.block_message == foreign.block_message
    assert unknown.approval_request_id is None
    assert runtime.guard.approvals.requests == ()
    assert world.events == []
