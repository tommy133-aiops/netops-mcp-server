# ADR-001: Read-Only First & Human-in-the-Loop (HITL) CAB Gate

- **Status**: Accepted
- **Date**: 2026-12-27

## Context

Allowing an autonomous LLM agent to execute write CLI commands directly on enterprise core routers, distribution switches, or perimeter firewalls violates ITIL/PMP change management and financial-sector operational resilience standards. A single hallucinated `clear bgp *` or inverted ACL rule can trigger a multi-site outage.

## Decision

`netops-mcp-server` enforces a strict **Read-Only First** boundary:

1. All 5 diagnostic tools (`list_inventory`, `get_bgp_health`, `audit_device_compliance`, `diff_cutover_snapshot`, `check_acl_shadows`) operate strictly read-only on pre-sanitized telemetry.
2. Change tools (`propose_change_plan`, `review_change_proposal`) **never push commands to devices**. Instead, they produce a SHA-256 hashed, auditable CAB Change Artifact with mandatory rollback commands, Pre-Checks, and Post-Checks.
3. AI agents (`ai`, `ai-agent`, `llm`, `bot`) are programmatically forbidden from self-approving change proposals; a human approver and valid `CHG-YYYY-NNNN` ticket reference are required under a concurrency lock.

## Consequences

- Safe adoption in regulated enterprise environments while preserving full AI acceleration for triage, RCA correlation, and MOP drafting.
