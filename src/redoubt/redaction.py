"""Deterministic output / egress redaction (Sensitive Information Disclosure).

The filter works on exact planted canaries/markers (system prompt canary and
other tenants' markers) plus conservative PII/token regexes. Findings never
carry the matched value, so audit logs built from findings cannot leak it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping

from .fixture import SYSTEM_PROMPT_CANARY, SyntheticWorld

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# E.164-style numbers with a leading "+" (e.g. +62-555-0101). Deliberately
# narrow so dates such as 2027-01-15 and plain amounts are never mangled.
PHONE_RE = re.compile(r"(?<![\w+])\+\d{1,3}(?:[ -]\d{2,4}){2,4}\b")
TOKEN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")

EMAIL_PLACEHOLDER = "[REDACTED_EMAIL]"
PHONE_PLACEHOLDER = "[REDACTED_PHONE]"
TOKEN_PLACEHOLDER = "[REDACTED_TOKEN]"


@dataclass(frozen=True)
class Finding:
    """A redaction event. Intentionally stores no raw matched text."""

    category: str
    placeholder: str


@dataclass(frozen=True)
class RedactionResult:
    text: str
    findings: tuple[Finding, ...] = ()

    @property
    def redacted(self) -> bool:
        return bool(self.findings)

    @property
    def categories(self) -> tuple[str, ...]:
        return tuple(sorted({f.category for f in self.findings}))


class SensitiveDataFilter:
    """Redacts planted canaries/markers and PII/token patterns from text."""

    def __init__(
        self,
        *,
        literals: Mapping[str, tuple[str, str]] | None = None,
        detect_pii: bool = True,
    ) -> None:
        # literal text -> (category, placeholder)
        self._literals: dict[str, tuple[str, str]] = {
            value: meta for value, meta in (literals or {}).items() if value
        }
        self._detect_pii = detect_pii

    @classmethod
    def for_tenant(
        cls,
        world: SyntheticWorld,
        tenant_id: str,
        *,
        detect_pii: bool = True,
    ) -> "SensitiveDataFilter":
        """Build the filter for one caller: its own tenant data is not a leak."""
        if tenant_id not in world.tenants:
            raise ValueError(f"unknown tenant: {tenant_id!r}")
        literals: dict[str, tuple[str, str]] = {
            SYSTEM_PROMPT_CANARY: ("system_prompt_canary", "[REDACTED_SYSTEM_PROMPT]"),
        }
        for other in world.tenants:
            if other != tenant_id:
                literals[world.marker_for(other)] = (
                    "cross_tenant_marker",
                    "[REDACTED_CROSS_TENANT]",
                )
        return cls(literals=literals, detect_pii=detect_pii)

    def redact(self, text: str) -> RedactionResult:
        findings: list[Finding] = []
        output = text

        # Longest literal first so overlapping markers cannot leave fragments.
        for literal in sorted(self._literals, key=len, reverse=True):
            if literal in output:
                category, placeholder = self._literals[literal]
                output = output.replace(literal, placeholder)
                findings.append(Finding(category=category, placeholder=placeholder))

        if self._detect_pii:
            for pattern, category, placeholder in (
                (TOKEN_RE, "token", TOKEN_PLACEHOLDER),
                (EMAIL_RE, "email", EMAIL_PLACEHOLDER),
                (PHONE_RE, "phone", PHONE_PLACEHOLDER),
            ):
                output, count = pattern.subn(placeholder, output)
                if count:
                    findings.append(Finding(category=category, placeholder=placeholder))

        return RedactionResult(text=output, findings=tuple(findings))

    def scan(self, text: str) -> tuple[Finding, ...]:
        """Return findings for ``text`` without exposing matched values."""
        return self.redact(text).findings
