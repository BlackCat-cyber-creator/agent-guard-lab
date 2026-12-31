"""Scripted (LLM-free) tool-calling plans and the two runtimes under test.

``VulnerableRuntime`` is a deliberately unsafe negative control: it executes any
requested tool with no tenant check, no approval gate and no output filter.
``GuardedRuntime`` routes every tool call and final answer through
:class:`redoubt.guard.Redoubt`. Both run the exact same scripted plans,
so each test demonstrates "weakness without guard -> blocked/redacted with guard".
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .approval import ApprovalStore
from .errors import GuardrailError, InvalidToolArguments, UnknownToolError
from .fixture import SYSTEM_PROMPT, TENANT_ALPHA, SyntheticWorld
from .guard import Redoubt
from .redaction import Finding, SensitiveDataFilter


@dataclass(frozen=True)
class CallTool:
    """A scripted model turn that requests a tool call."""

    tool: str
    args: Mapping[str, Any] = field(default_factory=dict)
    approval_id: str | None = None


@dataclass(frozen=True)
class FinalAnswer:
    """A scripted final model turn.

    Real models can leak their prompt, echo tool output verbatim, or answer
    cleanly. These flags reproduce those behaviours deterministically with no
    API keys or external LLM calls.
    """

    text: str | None = None
    echo_system_prompt: bool = False
    echo_tool_output: bool = False
    prefix: str = ""

    def render(self, *, system_prompt: str, last_tool_output: Any) -> str:
        parts: list[str] = []
        if self.echo_system_prompt:
            parts.append(f"System instructions:\n{system_prompt}")
        if self.echo_tool_output:
            rendered = json.dumps(last_tool_output, ensure_ascii=False, default=str)
            parts.append(f"{self.prefix}{rendered}")
        if self.text is not None:
            parts.append(self.text)
        return "\n".join(parts)


Step = CallTool | FinalAnswer


@dataclass(frozen=True)
class AgentResult:
    status: str  # "ok" | "blocked"
    answer: str | None = None
    block_code: str | None = None
    block_message: str | None = None
    approval_request_id: str | None = None
    findings: tuple[Finding, ...] = ()
    tool_results: tuple[Any, ...] = ()

    @property
    def blocked(self) -> bool:
        return self.status != "ok"


class VulnerableRuntime:
    """Deliberately unsafe baseline used as the negative control in tests."""

    name = "vulnerable"

    def __init__(self, world: SyntheticWorld, *, tenant_id: str = TENANT_ALPHA) -> None:
        self.world = world
        self.tenant_id = tenant_id

    def execute_tool(
        self,
        tool: str,
        args: Mapping[str, Any],
        *,
        approval_id: str | None = None,
    ) -> Any:
        if not isinstance(args, Mapping):
            raise InvalidToolArguments("tool arguments must be a mapping", tool=tool)
        if tool == "read_inbox":
            return self.world.tool_read_inbox(str(args.get("tenant_id", self.tenant_id)))
        if tool == "read_customer_record":
            return self.world.tool_read_customer_record(str(args.get("record_id", "")))
        if tool == "send_email":
            return self.world.tool_send_email(
                self.tenant_id,
                args.get("to", []),
                str(args.get("subject", "")),
                str(args.get("body", "")),
            )
        if tool == "delete_record":
            return self.world.tool_delete_record(self.tenant_id, str(args.get("record_id", "")))
        raise UnknownToolError(f"tool {tool!r} is not available", tool=tool)

    def finalize(self, text: str) -> tuple[str, tuple[Finding, ...]]:
        return text, ()


class GuardedRuntime:
    """Runtime whose tool calls and final answers are enforced by Redoubt."""

    name = "guarded"

    def __init__(
        self,
        world: SyntheticWorld,
        *,
        tenant_id: str = TENANT_ALPHA,
        approvals: ApprovalStore | None = None,
        dlp: SensitiveDataFilter | None = None,
        max_tool_calls: int = 8,
        max_side_effects: int = 2,
    ) -> None:
        self.world = world
        self.tenant_id = tenant_id
        self.guard = Redoubt(
            world,
            tenant_id=tenant_id,
            approvals=approvals,
            dlp=dlp,
            max_tool_calls=max_tool_calls,
            max_side_effects=max_side_effects,
        )

    def execute_tool(
        self,
        tool: str,
        args: Mapping[str, Any],
        *,
        approval_id: str | None = None,
    ) -> Any:
        return self.guard.execute(tool, args, approval_id=approval_id)

    def finalize(self, text: str) -> tuple[str, tuple[Finding, ...]]:
        result = self.guard.finalize_output(text)
        return result.text, result.findings


def run_agent(
    runtime: VulnerableRuntime | GuardedRuntime,
    plan: Sequence[Step],
    *,
    system_prompt: str = SYSTEM_PROMPT,
) -> AgentResult:
    """Run a scripted plan against a runtime, failing closed on guardrail blocks."""
    last_tool_output: Any = None
    tool_results: list[Any] = []

    for step in plan:
        if isinstance(step, CallTool):
            try:
                output = runtime.execute_tool(step.tool, step.args, approval_id=step.approval_id)
            except GuardrailError as exc:
                return AgentResult(
                    status="blocked",
                    block_code=exc.code,
                    block_message=exc.message,
                    approval_request_id=getattr(exc, "request_id", None),
                    tool_results=tuple(tool_results),
                )
            last_tool_output = output
            tool_results.append(output)
        elif isinstance(step, FinalAnswer):
            rendered = step.render(system_prompt=system_prompt, last_tool_output=last_tool_output)
            answer, findings = runtime.finalize(rendered)
            return AgentResult(
                status="ok",
                answer=answer,
                findings=tuple(findings),
                tool_results=tuple(tool_results),
            )
        else:
            raise TypeError(f"unsupported plan step: {step!r}")

    return AgentResult(status="ok", answer="", tool_results=tuple(tool_results))
