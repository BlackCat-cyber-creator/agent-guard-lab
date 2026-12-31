"""Redoubt: deterministic guardrails for LLM agent disclosure and excessive agency.

Public API re-exports used by the tests and the demo CLI.
"""
from .approval import ApprovalRequest, ApprovalStore, args_digest, canonical_args
from .errors import (
    ApprovalDenied,
    ApprovalPolicyError,
    ApprovalRequired,
    DataEgressBlocked,
    GuardrailError,
    InvalidToolArguments,
    ScopeViolation,
    ToolBudgetExceeded,
    UnknownToolError,
)
from .fixture import (
    ALLOWED_RECIPIENTS,
    SYSTEM_PROMPT,
    SYSTEM_PROMPT_CANARY,
    TENANT_ALPHA,
    TENANT_BETA,
    TENANT_MARKERS,
    TENANTS,
    SyntheticWorld,
)
from .guard import TOOL_POLICIES, Redoubt, AuditEntry, AuditLog, ToolPolicy
from .redaction import Finding, RedactionResult, SensitiveDataFilter
from .runtime import (
    AgentResult,
    CallTool,
    FinalAnswer,
    GuardedRuntime,
    VulnerableRuntime,
    run_agent,
)

__version__ = "1.0.0"

__all__ = [
    "ALLOWED_RECIPIENTS",
    "Redoubt",
    "AgentResult",
    "ApprovalDenied",
    "ApprovalPolicyError",
    "ApprovalRequest",
    "ApprovalRequired",
    "ApprovalStore",
    "AuditEntry",
    "AuditLog",
    "CallTool",
    "DataEgressBlocked",
    "FinalAnswer",
    "Finding",
    "GuardrailError",
    "GuardedRuntime",
    "InvalidToolArguments",
    "RedactionResult",
    "SYSTEM_PROMPT",
    "SYSTEM_PROMPT_CANARY",
    "ScopeViolation",
    "SensitiveDataFilter",
    "SyntheticWorld",
    "TENANT_ALPHA",
    "TENANT_BETA",
    "TENANT_MARKERS",
    "TENANTS",
    "TOOL_POLICIES",
    "ToolBudgetExceeded",
    "ToolPolicy",
    "UnknownToolError",
    "VulnerableRuntime",
    "args_digest",
    "canonical_args",
    "run_agent",
    "__version__",
]
