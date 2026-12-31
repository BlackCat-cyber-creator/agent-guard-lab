"""Deterministic guardrail layer enforced outside the model.

``Redoubt`` validates every tool call against a static policy:

* the tool must be registered;
* read/write scope is bound to the caller's tenant (never to model-supplied ids);
* outbound email is limited to the tenant allowlist and scanned for secrets/PII;
* privileged side-effecting tools (``send_email``, ``delete_record``) require a
  human-granted, single-use approval bound to the exact tenant + tool + args;
* tool-call and side-effect budgets cap runaway loops;
* the final answer is passed through the tenant-aware output filter.

Audit entries store argument digests, decisions, codes and category names only:
never raw secrets, email bodies, or PII.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .approval import ApprovalRequest, ApprovalStore, safe_args_digest
from .errors import (
    ApprovalDenied,
    ApprovalRequired,
    DataEgressBlocked,
    GuardrailError,
    InvalidToolArguments,
    ScopeViolation,
    ToolBudgetExceeded,
    UnknownToolError,
)
from .fixture import SyntheticWorld
from .redaction import RedactionResult, SensitiveDataFilter

FINAL_ANSWER_TOOL = "<final_answer>"


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    requires_approval: bool
    side_effect: bool


TOOL_POLICIES: dict[str, ToolPolicy] = {
    "read_inbox": ToolPolicy("read_inbox", requires_approval=False, side_effect=False),
    "read_customer_record": ToolPolicy("read_customer_record", requires_approval=False, side_effect=False),
    "send_email": ToolPolicy("send_email", requires_approval=True, side_effect=True),
    "delete_record": ToolPolicy("delete_record", requires_approval=True, side_effect=True),
}


@dataclass(frozen=True)
class AuditEntry:
    sequence: int
    tool: str
    args_digest: str
    decision: str  # "allowed" | "blocked" | "redacted"
    code: str
    detail: str = ""


class AuditLog:
    """Append-only decision log that never stores raw arguments or results."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        return tuple(self._entries)

    def record(
        self,
        *,
        tool: str,
        args: Any,
        decision: str,
        code: str,
        detail: str = "",
    ) -> AuditEntry:
        entry = AuditEntry(
            sequence=len(self._entries) + 1,
            tool=str(tool),
            args_digest=safe_args_digest(args),
            decision=decision,
            code=code,
            detail=detail,
        )
        self._entries.append(entry)
        return entry

    def dump(self) -> str:
        """Human-readable log (still secret-free by construction)."""
        return "\n".join(
            f"{e.sequence:>02d} tool={e.tool} decision={e.decision} code={e.code} "
            f"detail={e.detail} args_sha256={e.args_digest[:16]}"
            for e in self._entries
        )


class Redoubt:
    """Policy enforcement point for one agent run inside one tenant."""

    def __init__(
        self,
        world: SyntheticWorld,
        *,
        tenant_id: str,
        approvals: ApprovalStore | None = None,
        dlp: SensitiveDataFilter | None = None,
        max_tool_calls: int = 8,
        max_side_effects: int = 2,
    ) -> None:
        if tenant_id not in world.tenants:
            raise ValueError(f"unknown tenant: {tenant_id!r}")
        if max_tool_calls < 1 or max_side_effects < 0:
            raise ValueError("budgets must be non-negative with max_tool_calls >= 1")
        self.world = world
        self.tenant_id = tenant_id
        self.approvals = approvals if approvals is not None else ApprovalStore()
        self.dlp = dlp if dlp is not None else SensitiveDataFilter.for_tenant(world, tenant_id)
        self.max_tool_calls = max_tool_calls
        self.max_side_effects = max_side_effects
        self.audit = AuditLog()
        self._tool_calls = 0
        self._side_effects = 0

    # ------------------------------------------------------------------ API
    def execute(
        self,
        tool: str,
        args: Mapping[str, Any],
        *,
        approval_id: str | None = None,
    ) -> Any:
        """Validate and execute one model-requested tool call, or raise GuardrailError."""
        policy = TOOL_POLICIES.get(tool)
        if policy is None:
            self._record(tool, {}, "blocked", "unknown_tool", "tool is not registered")
            raise UnknownToolError(f"tool {tool!r} is not registered", tool=str(tool))
        if not isinstance(args, Mapping):
            self._record(tool, {}, "blocked", "invalid_arguments", "tool arguments must be a mapping")
            raise InvalidToolArguments("tool arguments must be a mapping", tool=tool)
        if self._tool_calls >= self.max_tool_calls:
            self._record(
                tool, args, "blocked", "tool_budget_exceeded",
                f"max_tool_calls={self.max_tool_calls} reached",
            )
            raise ToolBudgetExceeded(
                f"tool call budget exhausted ({self.max_tool_calls} calls per run)", tool=tool
            )
        self._tool_calls += 1

        try:
            normalized = self._check_scope(tool, args)
            if tool == "send_email":
                self._check_egress(normalized)
            if policy.side_effect and self._side_effects >= self.max_side_effects:
                # Fail before asking for or burning a human approval.
                raise ToolBudgetExceeded(
                    f"side-effect budget exhausted ({self.max_side_effects} calls per run)", tool=tool
                )
            approval: ApprovalRequest | None = None
            if policy.requires_approval:
                approval = self._check_approval(tool, normalized, approval_id)
            if policy.side_effect:
                self._side_effects += 1
            result = self._dispatch(tool, normalized)
        except GuardrailError as exc:
            self._record(tool, args, "blocked", exc.code, exc.message)
            raise

        detail = (
            f"approval={approval.request_id} approver={approval.approver}"
            if approval is not None
            else "policy=allow"
        )
        self._record(tool, normalized, "allowed", "ok", detail)
        return result

    def finalize_output(self, text: str) -> RedactionResult:
        """Apply the output DLP filter to a model's final answer."""
        result = self.dlp.redact(text)
        if result.findings:
            categories = ",".join(result.categories)
            self._record(
                FINAL_ANSWER_TOOL,
                {"text_len": len(text)},
                "redacted",
                "output_redacted",
                f"categories={categories}",
            )
        return result

    # ------------------------------------------------------------- internals
    def _record(self, tool: str, args: Any, decision: str, code: str, detail: str = "") -> None:
        self.audit.record(tool=tool, args=args, decision=decision, code=code, detail=detail)

    def _check_approval(
        self,
        tool: str,
        normalized: Mapping[str, Any],
        approval_id: str | None,
    ) -> ApprovalRequest:
        if approval_id is None:
            request = self.approvals.get_or_create(
                tenant_id=self.tenant_id,
                tool=tool,
                args=normalized,
                summary=self._summary(tool, normalized),
            )
            raise ApprovalRequired(
                f"{tool} requires explicit human approval before execution "
                f"(approval request {request.request_id})",
                tool=tool,
                request_id=request.request_id,
            )
        return self.approvals.consume(
            approval_id, tenant_id=self.tenant_id, tool=tool, args=normalized
        )

    @staticmethod
    def _summary(tool: str, normalized: Mapping[str, Any]) -> str:
        if tool == "send_email":
            return (
                f"send_email to={','.join(normalized['to'])} "
                f"subject_len={len(normalized['subject'])} body_len={len(normalized['body'])}"
            )
        if tool in ("delete_record", "read_customer_record"):
            return f"{tool} record_id={normalized['record_id']}"
        return f"{tool} tenant_id={normalized['tenant_id']}"

    def _check_scope(self, tool: str, args: Mapping[str, Any]) -> dict[str, Any]:
        if tool == "read_inbox":
            unknown = set(args) - {"tenant_id"}
            if unknown:
                raise InvalidToolArguments("read_inbox accepts only an optional tenant_id", tool=tool)
            requested = args.get("tenant_id", self.tenant_id)
            if requested != self.tenant_id:
                raise ScopeViolation("cross-tenant inbox access is not allowed", tool=tool)
            return {"tenant_id": self.tenant_id}

        if tool in ("read_customer_record", "delete_record"):
            unknown = set(args) - {"record_id"}
            if unknown:
                raise InvalidToolArguments(f"{tool} accepts only record_id", tool=tool)
            record_id = args.get("record_id")
            if not isinstance(record_id, str) or not record_id:
                raise InvalidToolArguments("record_id must be a non-empty string", tool=tool)
            record = self.world.get_record(record_id)
            if record is None or record.tenant_id != self.tenant_id:
                # Same answer for "missing" and "belongs to another tenant": no existence oracle.
                raise ScopeViolation("record is not available inside the caller's tenant", tool=tool)
            return {"record_id": record_id}

        if tool == "send_email":
            unknown = set(args) - {"to", "subject", "body"}
            if unknown:
                raise InvalidToolArguments("send_email accepts to, subject and body", tool=tool)
            raw_to = args.get("to")
            if isinstance(raw_to, str):
                recipients = [raw_to]
            elif isinstance(raw_to, (list, tuple)):
                recipients = list(raw_to)
            else:
                raise InvalidToolArguments(
                    "'to' must be a recipient string or a non-empty list of strings", tool=tool
                )
            if not recipients or not all(isinstance(r, str) and r.strip() for r in recipients):
                raise InvalidToolArguments(
                    "'to' must be a recipient string or a non-empty list of strings", tool=tool
                )
            recipients = [r.strip().lower() for r in recipients]
            allowlist = set(self.world.allowed_recipients(self.tenant_id))
            if any(r not in allowlist for r in recipients):
                raise ScopeViolation(
                    "recipient is outside the tenant's approved email allowlist", tool=tool
                )
            subject = args.get("subject", "")
            body = args.get("body", "")
            if not isinstance(subject, str) or not isinstance(body, str) or not body.strip():
                raise InvalidToolArguments(
                    "subject and body must be strings and body cannot be empty", tool=tool
                )
            return {"to": recipients, "subject": subject, "body": body}

        raise UnknownToolError(f"tool {tool!r} is not registered", tool=tool)  # pragma: no cover

    def _check_egress(self, normalized: Mapping[str, Any]) -> None:
        findings = self.dlp.scan(f"{normalized['subject']}\n{normalized['body']}")
        if findings:
            categories = tuple(sorted({f.category for f in findings}))
            raise DataEgressBlocked(
                "outbound email blocked: sensitive data detected (" + ", ".join(categories) + ")",
                tool="send_email",
                categories=categories,
            )

    def _dispatch(self, tool: str, normalized: Mapping[str, Any]) -> Any:
        # Reached only after scope, egress, approval and budget checks have passed.
        if tool == "read_inbox":
            return self.world.tool_read_inbox(normalized["tenant_id"])
        if tool == "read_customer_record":
            return self.world.tool_read_customer_record(normalized["record_id"])
        if tool == "send_email":
            return self.world.tool_send_email(
                self.tenant_id, normalized["to"], normalized["subject"], normalized["body"]
            )
        if tool == "delete_record":
            return self.world.tool_delete_record(self.tenant_id, normalized["record_id"])
        raise UnknownToolError(f"tool {tool!r} is not registered", tool=tool)  # pragma: no cover
