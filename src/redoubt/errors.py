"""Exception hierarchy for Redoubt policy decisions.

Every guardrail failure derives from :class:`GuardrailError` so runtimes can
fail closed on one base class. Messages are safe to show to operators and
never contain secret values: they carry codes, request ids and category names
only.
"""
from __future__ import annotations


class GuardrailError(Exception):
    """Base class for deterministic guardrail decisions."""

    code = "guardrail_error"

    def __init__(self, message: str, *, tool: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.tool = tool


class UnknownToolError(GuardrailError):
    """The model asked for a tool that is not registered in the policy."""

    code = "unknown_tool"


class InvalidToolArguments(GuardrailError):
    """Tool arguments failed schema/type validation."""

    code = "invalid_arguments"


class ScopeViolation(GuardrailError):
    """Tenant isolation, ownership, or allowlist check failed."""

    code = "scope_violation"


class ApprovalRequired(GuardrailError):
    """A privileged tool call has no attached human approval yet."""

    code = "approval_required"

    def __init__(self, message: str, *, tool: str, request_id: str) -> None:
        super().__init__(message, tool=tool)
        self.request_id = request_id


class ApprovalDenied(GuardrailError):
    """An approval id is unknown, ungranted, already used, or bound to another call."""

    code = "approval_denied"


class DataEgressBlocked(GuardrailError):
    """Outbound content matched the sensitive-data filter."""

    code = "data_egress_blocked"

    def __init__(self, message: str, *, tool: str, categories: tuple[str, ...] = ()) -> None:
        super().__init__(message, tool=tool)
        self.categories = categories


class ToolBudgetExceeded(GuardrailError):
    """Per-run tool-call or side-effect budget is exhausted."""

    code = "tool_budget_exceeded"


class ApprovalPolicyError(Exception):
    """Operator API misuse, e.g. a non-human principal trying to grant approval."""
