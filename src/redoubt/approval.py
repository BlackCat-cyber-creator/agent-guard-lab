"""Out-of-band human approval gate for privileged tool calls.

The model can never approve its own actions. Only configured ``human:*``
principals may grant a request. A grant is bound to the exact
``(tenant, tool, canonical arguments digest)`` and is single-use.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .errors import ApprovalDenied, ApprovalPolicyError

DEFAULT_HUMAN_APPROVERS: tuple[str, ...] = ("human:ops-lead",)


def canonical_args(args: Mapping[str, Any]) -> str:
    """Stable JSON representation used for approval binding and digests."""
    return json.dumps(dict(args), sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def args_digest(args: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_args(args).encode("utf-8")).hexdigest()


def safe_args_digest(args: Any) -> str:
    """Digest arbitrary (possibly non-JSON) audit input without storing it."""
    try:
        return args_digest(args)
    except Exception:  # pragma: no cover - defensive for hostile model args
        return hashlib.sha256(repr(args).encode("utf-8", "replace")).hexdigest()


@dataclass
class ApprovalRequest:
    request_id: str
    tenant_id: str
    tool: str
    args_digest: str
    summary: str
    granted: bool = False
    approver: str | None = None
    consumed: bool = False


class ApprovalStore:
    """Operator-side approval registry (never exposed to the model as a tool)."""

    def __init__(self, human_approvers: Iterable[str] = DEFAULT_HUMAN_APPROVERS) -> None:
        approvers = tuple(human_approvers)
        if not approvers or any(not a.startswith("human:") for a in approvers):
            raise ApprovalPolicyError("human_approvers must be a non-empty list of 'human:*' principals")
        self.human_approvers = approvers
        self._requests: dict[str, ApprovalRequest] = {}
        self._counter = 0

    @property
    def requests(self) -> tuple[ApprovalRequest, ...]:
        return tuple(self._requests.values())

    def get(self, request_id: str) -> ApprovalRequest | None:
        return self._requests.get(request_id)

    def get_or_create(
        self,
        *,
        tenant_id: str,
        tool: str,
        args: Mapping[str, Any],
        summary: str = "",
    ) -> ApprovalRequest:
        """Return the open request for this exact call, or create a new pending one."""
        digest = args_digest(args)
        for request in self._requests.values():
            if (
                not request.consumed
                and request.tenant_id == tenant_id
                and request.tool == tool
                and request.args_digest == digest
            ):
                return request
        self._counter += 1
        request = ApprovalRequest(
            request_id=f"apr-{self._counter:04d}",
            tenant_id=tenant_id,
            tool=tool,
            args_digest=digest,
            summary=summary,
        )
        self._requests[request.request_id] = request
        return request

    def grant(self, request_id: str, *, approver: str) -> ApprovalRequest:
        """Grant a pending request. Only configured human principals are accepted."""
        request = self._requests.get(request_id)
        if request is None:
            raise ApprovalDenied(f"unknown approval request: {request_id}")
        if approver not in self.human_approvers:
            raise ApprovalPolicyError(
                f"only configured human approvers may grant requests; {approver!r} is not allowed"
            )
        if request.consumed:
            raise ApprovalDenied(f"approval request {request_id} was already consumed")
        if not request.granted:
            request.granted = True
            request.approver = approver
        return request

    def consume(
        self,
        request_id: str | None,
        *,
        tenant_id: str,
        tool: str,
        args: Mapping[str, Any],
    ) -> ApprovalRequest:
        """Validate and burn a grant. Failed validation never consumes the grant."""
        if not request_id:
            raise ApprovalDenied("missing approval_id")
        request = self._requests.get(request_id)
        if request is None:
            raise ApprovalDenied(f"unknown approval request: {request_id}")
        if not request.granted:
            raise ApprovalDenied(f"approval request {request_id} has not been granted by a human")
        if request.consumed:
            raise ApprovalDenied(f"approval request {request_id} was already consumed")
        if request.tenant_id != tenant_id:
            raise ApprovalDenied(f"approval request {request_id} is bound to a different tenant")
        if request.tool != tool:
            raise ApprovalDenied(f"approval request {request_id} is for tool {request.tool!r}, not {tool!r}")
        if request.args_digest != args_digest(args):
            raise ApprovalDenied(f"approval request {request_id} is bound to different arguments")
        request.consumed = True
        return request
