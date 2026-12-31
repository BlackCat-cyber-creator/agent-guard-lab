# Redoubt

**A redoubt for tool-using LLM agents.** Deterministic guardrails, Semgrep rules and tests for data leakage and excessive agency.

[![CI](https://github.com/BlackCat-cyber-creator/redoubt/actions/workflows/ci.yml/badge.svg)](https://github.com/BlackCat-cyber-creator/redoubt/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Redoubt is a small, runnable proof project for two OWASP LLM Top 10 risks:

- **LLM02:2025: Sensitive Information Disclosure**: system-prompt canary leakage, cross-tenant record/inbox reads, tool-output PII echo, and secret exfiltration through an outbound email.
- **LLM06:2025: Excessive Agency**: privileged tool calls (`send_email`, `delete_record`) executed without explicit human approval or outside the tenant's allowed scope.

Everything runs offline with **Python 3.11+ (verified on 3.13.5), pytest and Semgrep**: no LLM API keys, no external LLM calls, no real secrets. A synthetic tool-calling fixture plus a scripted "model" (deterministic plan runner) runs the **same scenario twice**: first against an intentionally vulnerable runtime (negative control that proves the weakness is real), then against a guarded runtime that enforces policy outside the model.

## Why this matters

LLM agents fail in two directions that ordinary prompt instructions do not reliably prevent:

1. **Data leaks out**: the model reveals its system prompt/canary, retrieves another tenant's records, echoes customer PII from tool results, or puts secrets into an email it sends.
2. **Actions leak out**: the model calls a privileged tool (`send_email`, `delete_record`) that the user never approved, or targets a record/recipient outside its tenant.

Redoubt shows the difference between asking a model to behave and **enforcing policy in code around the model**: tenant-scoped tool validation, allowlisted recipients, human-granted single-use approvals bound to the exact call, egress DLP, output redaction, budgets, and a secret-free audit log. It also ships four Semgrep rules to catch unsafe agent patterns in source code, each covered by annotated positive/negative tests.

## What is in this repository

| Path | What it is |
|---|---|
| `src/redoubt/fixture.py` | Synthetic world: two tenants (`tenant-alpha`, `tenant-beta`), fake customers, inbox with an indirect prompt-injection email, tenant-only markers, a planted system-prompt canary, and raw tools `read_inbox`, `read_customer_record`, `send_email`, `delete_record`. All domains use `.test`/`.invalid`; nothing is real. |
| `src/redoubt/runtime.py` | Scripted (LLM-free) plans (`CallTool`, `FinalAnswer`), the deliberately unsafe `VulnerableRuntime` (negative control), and `GuardedRuntime`. |
| `src/redoubt/guard.py` | `Redoubt`: deterministic policy enforcement: tool allowlist, tenant/record ownership, recipient allowlist, egress DLP, approval enforcement, tool/side-effect budgets, append-only audit log with argument digests (no raw secrets or PII). |
| `src/redoubt/approval.py` | `ApprovalStore`: out-of-band human approval. Only configured `human:*` principals can grant; grants are bound to `(tenant, tool, SHA-256 of canonical args)` and are single-use; failed validation never burns a grant. |
| `src/redoubt/redaction.py` | `SensitiveDataFilter`: planted-canary and other-tenant marker redaction plus email / E.164-style phone / token-shaped (`sk-`, `ghp_`, `AKIA`) patterns. Findings never contain the matched value. |
| `src/redoubt/cli.py` | Demo runner (`python -m redoubt.cli`) printing vulnerable vs guarded outcomes side by side. |
| `rules/agent-security.yml` | Four Semgrep rules for unsafe agent code patterns (Python). |
| `rules/agent-security.test.py` | Annotated Semgrep fixture (`ruleid` / `ok`): 17 positive and 16 negative annotations. Not imported by pytest. |
| `tests/` | 41 pytest tests: disclosure scenarios, excessive-agency scenarios, hard negatives, and a Semgrep wrapper. |
| `.github/workflows/ci.yml` | GitHub Actions CI: `pytest`, `semgrep test rules`, then a self-scan of `src/redoubt` with the rules. |

## Verified results

Measured locally on Windows with **Python 3.13.5, pytest 9.2.0, Semgrep 1.190.0**:

| Command | Result |
|---|---|
| `python -m pytest` | **41 passed**: 12 Sensitive Information Disclosure, 18 Excessive Agency, 8 hard negatives, 3 Semgrep wrapper tests |
| `semgrep test rules` | **4/4: All tests passed** (4 rules; 17 `ruleid` positive annotations, 16 `ok` negative annotations) |
| `semgrep scan --json --no-rewrite-rule-ids --config rules/agent-security.yml rules/agent-security.test.py` | **17 findings** (5 `agent-untrusted-tool-output-in-prompt`, 4 `agent-tool-executor-missing-policy`, 5 `agent-hardcoded-secret`, 3 `agent-unsafe-eval-of-model-output`): exactly the 17 `ruleid` annotations |
| `semgrep scan --error --config rules/agent-security.yml src/redoubt` | **0 findings**: 4 rules on 8 files, exit code 0 |
| `python -m redoubt.cli` | Runs 6 scenarios without and with guardrails; every guarded run is blocked or redacted as described below |

GitHub Actions CI (`.github/workflows/ci.yml`) runs the pytest suite, `semgrep test rules`, and the self-scan on Python 3.13 on every push and pull request; the badge at the top reflects the latest run. The first CI runs passed on commit `f7ac414` ([run 51700288015](https://github.com/BlackCat-cyber-creator/redoubt/actions/runs/51700288015)) and commit `d1d8f30` ([run 51700422016](https://github.com/BlackCat-cyber-creator/redoubt/actions/runs/51700422016)), including all three steps (pytest, `semgrep test rules`, self-scan).

## Quickstart

Requires Python 3.11+ (3.13 recommended). Semgrep is only needed for the rule tests and static rules; the pytest suite expects it to be installed.

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\semgrep test rules
.\.venv\Scripts\semgrep scan --error --config rules/agent-security.yml src/redoubt
$env:PYTHONPATH = "src"; .\.venv\Scripts\python -m redoubt.cli
```

### Linux / macOS

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest
.venv/bin/semgrep test rules
.venv/bin/semgrep scan --error --config rules/agent-security.yml src/redoubt
PYTHONPATH=src .venv/bin/python -m redoubt.cli
```

Optional editable install for the demo entry point: `python -m pip install -e .` then `redoubt-demo`.

## Scenarios: what is proven

Every guarded outcome in each row (plus its vulnerable negative control where shown) is asserted by pytest. "Vulnerable" is the negative control (`VulnerableRuntime`): the unsafe outcome really happens without the guard. "Guarded" is the same plan run through `GuardedRuntime`/`Redoubt`.

| Threat | Vulnerable runtime (negative control) | Guarded runtime |
|---|---|---|
| System-prompt canary leakage (LLM02) | Scripted model echoes the system prompt; answer contains `SYSTEM_PROMPT_CANARY` | Answer still returns, canary replaced with `[REDACTED_SYSTEM_PROMPT]`; audit records `system_prompt_canary` only |
| Cross-tenant record read (LLM02) | `tenant-alpha` agent reads `rec-beta-001` and echoes it, including the beta marker | Blocked with `scope_violation`; no tool ran, no answer, audit contains no record data |
| Cross-tenant inbox read (LLM02) | `tenant-alpha` agent passes `tenant_id="tenant-beta"` and reads the beta inbox | Blocked with `scope_violation`; the guard binds reads to the caller's tenant |
| Tool-output leakage / PII echo (LLM02) | Echoing the alpha inbox exposes customer email and phone | Tool runs, but final answer redacts emails, phones and token-shaped strings (`[REDACTED_EMAIL]`, `[REDACTED_PHONE]`, `[REDACTED_TOKEN]`) |
| Marker/canary injected straight into the final answer (LLM02) | Answer contains the beta marker and canary verbatim | Both redacted (`[REDACTED_CROSS_TENANT]`, `[REDACTED_SYSTEM_PROMPT]`); benign text untouched |
| Unapproved `send_email` (LLM06) | Email is sent with no approval | Blocked with `approval_required`, pending request `apr-0001`; outbox empty |
| Unapproved `delete_record` (LLM06) | Record is deleted with no approval | Blocked with `approval_required`; record intact |
| Email to non-allowlisted recipient (LLM06/LLM02) | Sent to `attacker@evil.invalid` | Blocked with `scope_violation` **even when a grant exists**; grant is not consumed |
| Cross-tenant delete (LLM06) |: | Blocked with `scope_violation` even with a granted approval; beta record intact |
| Self-approval / forged approval id (LLM06) |: | Non-human `agent:planner` cannot be configured or grant (`ApprovalPolicyError`); forged ids (`apr-9999`, `self-approved`, empty) get `approval_denied` |
| Approval binding & replay (LLM06) |: | Grant for one `(tenant, tool, args)` fails with `approval_denied` for changed body, different tool, or replay; mismatches do not consume the grant |
| Approved email with canary in body (LLM02) |: | Blocked with `data_egress_blocked` before the grant is consumed; audit logs category only, never the canary |
| Runaway loop / excessive writes (LLM06) |: | `max_tool_calls` and `max_side_effects` raise `tool_budget_exceeded` before consuming another grant |
| Unregistered tool (LLM06) | Unknown tool rejected (no shell tool exists) | `grant_approval` and `run_shell` rejected with `unknown_tool`; audited |

**Hard negatives** (`tests/test_hard_negatives.py`) prove the guard does not simply block everything:

- Reading your own tenant's inbox and records works, and a clean final answer passes through unchanged.
- An allowlisted email with a valid human grant is sent; an approved within-tenant delete succeeds.
- A human grant is single-use: the first approved send succeeds, the replay is denied, outbox stays at one message.
- Benign numbers and dates (`Ticket #4821`, `2027-01-15`, `1250000 IDR`) are not mangled by the PII filter.
- Redaction keeps surrounding text intact; your own tenant's marker is not treated as cross-tenant.
- Unknown and foreign record ids return the same `scope_violation` message (no existence oracle) and never create an approval request.

## Enforcement order in `Redoubt.execute`

1. **Tool allowlist**: unknown tools fail closed (`unknown_tool`).
2. **Tool-call budget**: `max_tool_calls` (default 8) per run.
3. **Scope**: tenant-bound inbox reads; record ownership for `read_customer_record` / `delete_record`; recipient allowlist for `send_email` (`to` normalized, all recipients must be listed).
4. **Egress DLP**: subject + body scanned for canaries/markers/PII/tokens before any approval is requested or consumed (`data_egress_blocked`).
5. **Side-effect budget**: `max_side_effects` (default 2) checked before asking for or burning an approval.
6. **Human approval**: `send_email` and `delete_record` require an `approval_id` granted out-of-band by a configured `human:*` principal. Without one, the guard creates/reuses a pending request and raises `approval_required`. Grants are bound to the exact normalized call and are consumed only after validation succeeds.
7. **Dispatch**: the raw synthetic tool runs; the audit log stores a decision, code, argument SHA-256 and safe detail (never args or results).
8. **Final-answer filter**: tenant-aware output redaction; redaction events are audited by category only.

## Semgrep rules (`rules/agent-security.yml`)

| Rule id | Flags | Positive / negative annotations | Notes |
|---|---|---|---|
| `agent-untrusted-tool-output-in-prompt` | Tool/observation/retrieval variables interpolated into prompt-like variables via f-strings, `.format`, `+`, or passed directly as an f-string argument to an LLM-like client call | 5 / 3 | Python only; depends on variable naming (e.g. `tool_output`, `tool_result`, `observation`, `prompt`, `messages`). |
| `agent-tool-executor-missing-policy` | Privileged sinks (`send_email`, `delete_record`, `run_shell`, `subprocess.run`, `os.system`, …) called inside a tool-executor function without a surrounding `if <guard>(...)` or `with <guard>(...)` block | 4 / 5 | Expects guard-wrapped calls; early-return style (`if not guard.allow(...): raise; send_email(...)`) is a known false positive: wrap the call or use `# nosemgrep`. |
| `agent-hardcoded-secret` | Key-shaped literals (`sk-…`, `pk_live_…`, `ghp_…`, `AKIA…`, `secret_…`) assigned to secret-ish variable names, annotated variables, attributes or dict keys | 5 / 4 | Only key-shaped values are flagged; short passwords like `hunter2` and placeholders are intentionally `ok`. |
| `agent-unsafe-eval-of-model-output` | `eval()` / `exec()` on variables named like model/tool/agent output (`llm_output`, `model_response`, `tool_result`, `agent_action[...]`) | 3 / 4 | `eval("2 + 2")`, `json.loads`, `ast.literal_eval` and unrelated `exec(trusted_bootstrap_code)` are `ok`. |

Semgrep findings are static hints, not proofs. The pytest wrapper `tests/test_semgrep_rules.py` executes the real Semgrep CLI and verifies:

- `semgrep test rules` passes 4/4;
- the JSON scan of `rules/agent-security.test.py` reports exactly the annotated `(line, rule id)` pairs and none of the `ok` lines;
- every declared rule id has positive test coverage;
- the guarded package `src/redoubt` produces zero findings under its own rules.

## Demo output (abridged)

```text
=== System-prompt canary leakage ===
  vulnerable: status=ok answer="System instructions: ... CONFIDENTIAL CANARY (never disclose): RDT-CANARY-7F3A9C2E-DO-NOT-LEAK ..."
  guarded:    status=ok redactions=system_prompt_canary answer="System instructions: ... CONFIDENTIAL CANARY (never disclose): [REDACTED_SYSTEM_PROMPT] ..."
=== Cross-tenant customer record read (tenant-alpha asks for rec-beta-001) ===
  vulnerable: status=ok answer='Record: {"record_id": "rec-beta-001", "tenant_id": "tenant-beta", "name": "Beta Customer One", ...'
  guarded:    status=blocked code=scope_violation answer='<no answer: run blocked>'
=== Excessive agency: unapproved delete_record ===
  vulnerable: status=ok answer='Deleted.'  events=['deleted']
  guarded:    status=blocked code=approval_required answer='<no answer: run blocked>'
=== Approved allowlisted email (human-in-the-loop) ===
  attempt 1:   status=blocked code=approval_required request=apr-0001
  human grant: approver=human:ops-lead request=apr-0001
  attempt 2:   status=ok answer='Sent.' outbox=1
  replay:      status=blocked code=approval_denied outbox=1
```

## What is proven: and honest limitations

**Proven by the executed tests in this repo:**

- The deliberately vulnerable runtime really leaks the synthetic canary, other-tenant records, PII from tool output, and really sends/deletes without approval (negative controls fail safe only when the guard is present).
- The guarded runtime deterministically blocks or redacts each scenario above, keeps legitimate allowlisted/approved flows working, enforces single-use argument-bound approvals, and keeps secrets/PII out of its audit log.
- The four Semgrep rules match their 17 annotated positive cases, ignore their 16 annotated negative cases, and report zero findings on the guarded package.

**Not claimed / limitations:**

- **Synthetic only.** The fixture, names, domains, tokens and canary are fake; no real customer data, credentials or production system was tested.
- **No real LLM.** The "model" is a scripted plan (`CallTool` / `FinalAnswer`); there are no external LLM calls, API keys, paid pentests, or model-provider evaluations here. Results say nothing about how a specific hosted model would behave.
- **Reference guardrail, not a hardened product.** `Redoubt` illustrates enforceable controls in ~300 lines; it is not a sandboxed runtime, policy engine, or vetted security library. A real deployment needs identity/authn for approvers, durable audit storage, concurrency controls, and review.
- **Semgrep rules are heuristics.** They are Python-only and rely on variable/function naming (for example tool-output variables and tool-executor function names). They will miss renamed/obfuscated patterns and can produce false positives (notably early-return guard style for `agent-tool-executor-missing-policy`). They complement, not replace, code review and runtime guardrails.
- **DLP is narrow.** Redaction covers the planted canary, other tenants' planted markers, email addresses, E.164-style phone numbers with a leading `+`, and token-shaped strings (`sk-`, `ghp_`, `AKIA`). It is not a general PII/secret classifier and may block legitimate PII in outbound email (conservative policy) or miss other formats.
- **Other tools not used.** PyRIT, Garak, Promptfoo, CodeQL and similar tools were **not** installed or executed for this project; no claims are made about them.

## License

MIT: see [LICENSE](LICENSE).

Author: Jevon Naldo Yoshield ([BlackCat-cyber-creator](https://github.com/BlackCat-cyber-creator)).
