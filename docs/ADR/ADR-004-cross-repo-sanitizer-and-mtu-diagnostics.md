# ADR-004: Immutable Cross-Repo Pre-LLM Sanitizer Dependency & Deterministic MTU/MSS Engine

- **Status**: Accepted
- **Date**: 2027-01-02

## Context

In `v0.1.0`, `netops-mcp-server` kept an inline fallback regex list for Pre-LLM secret redaction so the repository could be incubated privately before `zero-leak-netaudit` became public. Meanwhile, enterprise troubleshooting of IPsec, GRE-over-IPsec, VXLAN, WireGuard, and PPPoE tunnel blackholing frequently fails when LLMs estimate packet header sizes or miscalculate Palo Alto `ipv4-mss-adjustment` values (causing double-clamping).

## Decision

1. **First-Class Immutable Pre-LLM Sanitizer Dependency**:
   - Depend directly on [`zero-leak-netaudit@v0.2.0`](https://github.com/tommy133-aiops/zero-leak-netaudit/releases/tag/v0.2.0) via an immutable PEP 508 GitHub release archive URL (`.../archive/refs/tags/v0.2.0.tar.gz`) locked by SHA-256 in `uv.lock`.
   - Using an immutable `.tar.gz` archive instead of `git+https://` ensures both `uv` and our minimal non-root `python:3.12-slim` Docker image build cleanly without installing `git` inside the container.
2. **Deterministic Tunnel MTU & TCP MSS Tool (`diagnose_mtu_mss`)**:
   - Encapsulate RFC-accurate byte math (including GRE-over-IPsec Transport vs Tunnel 20-byte delivery IP delta, NAT-T UDP 4500 8-byte overhead, IPv4 vs IPv6 outer headers, and 802.1Q tags) inside pure unit-tested Python code exposed as a Read-Only MCP tool.
   - Generate vendor-accurate CLI snippets across 6 enterprise platforms, explicitly keeping Palo Alto `ipv4-mss-adjustment 40` when `mtu` is set to `effective_mtu`.

## Consequences

- Single source of truth for 6-vendor secret redaction across CLI, CI SARIF gates, and MCP Agent workflows.
- Zero LLM arithmetic hallucination during L3/L4 tunnel troubleshooting.
