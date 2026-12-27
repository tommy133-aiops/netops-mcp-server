# ADR-003: Zero-Hardware Multi-Vendor Replay Inventory for CI & Safe Evaluation

- **Status**: Accepted
- **Date**: 2026-12-27

## Context

Network automation repositories frequently require proprietary vendor VM images (requiring 16–64 GB RAM and commercial licenses) just to run unit tests or evaluate architecture.

## Decision

Bundle a strictly synthetic RFC 5737 / RFC 1918 multi-vendor replay inventory (`SyntheticLabInventory`) covering Cisco IOS-XE, Huawei VRP, Palo Alto PAN-OS, and FortiGate FortiOS so any engineer or CI runner can validate MCP tool schemas, BGP health parsing, Pre-LLM sanitization, and CAB approval locks in under 60 seconds with zero physical hardware.

## Consequences

- Instantaneous CI validation (`pytest` runs in <1s) and effortless local Docker evaluation (`docker run --rm netops-mcp-server`).
- Live SSH/NETCONF/RESTCONF connectors (e.g., Nornir/Scrapli) can be plugged in behind the same read-only snapshot contract without altering MCP tool schemas or guardrails.
