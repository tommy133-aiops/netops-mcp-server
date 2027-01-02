# netops-mcp-server

**Read-Only First, CAB-guardrailed Model Context Protocol (MCP) server for deterministic multi-vendor Network AIOps.**

[![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest%20%7C%20gitleaks-0ea5e9)](.github/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-3b82f6)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-10b981)](LICENSE)

Enterprise Network AIOps fails when LLM agents are handed raw credentials or direct SSH write access. `netops-mcp-server` implements the **Guardrailed Agentic NetOps** pattern:

- **Strict Read-Only Diagnostics**: 6 deterministic multi-vendor tools (`list_inventory`, `get_bgp_health`, `audit_device_compliance`, `diff_cutover_snapshot`, `check_acl_shadows`, `diagnose_mtu_mss`) with zero LLM hallucination.
- **Pre-LLM Zero-Leak Boundary**: Powered directly by [`zero-leak-netaudit@v0.2.0`](https://github.com/tommy133-aiops/zero-leak-netaudit) to strip Cisco, Huawei, Juniper, Palo Alto, FortiGate, and F5 credentials before any payload reaches the LLM context.
- **Deterministic CLI Policy Gate + HITL CAB Workflow**: Hard-blocks destructive multi-vendor commands (`reload`, `write erase`, `reset saved-configuration`, `request system zeroize`, `execute factoryreset`, `clear bgp *`, `debug all`), requires rollback commands, enforces human CAB approval (`CHG-YYYY-NNNN`) under a thread-safe concurrency lock, and records an append-only audit trail.

---

## Architecture & Control Flow

```mermaid
sequenceDiagram
    participant Agent as LLM / MCP Client
    participant MCP as netops-mcp-server (MCP SDK v2)
    participant San as Pre-LLM Sanitizer
    participant Pol as Deterministic Policy Gate
    participant CAB as Human CAB Approver

    Agent->>MCP: audit_device_compliance("lab-core-sw01")
    MCP->>San: Strip secrets before LLM exposure
    San-->>MCP: Sanitized findings + score
    MCP-->>Agent: Structured JSON (0 secrets leaked)

    Agent->>MCP: propose_change_plan(commands, rollback)
    MCP->>Pol: Check POL-001..POL-007
    alt Destructive command or missing rollback
        Pol-->>MCP: BLOCKED_BY_POLICY
        MCP-->>Agent: Denied with violation rule_id
    else Policy clean
        Pol-->>MCP: PENDING_CAB_APPROVAL + SHA-256 hash
        MCP-->>Agent: Proposal ID (NEVER auto-pushed)
        CAB->>MCP: review_change_proposal(approve, CHG-2026-0142)
        MCP-->>CAB: APPROVED_FOR_MAINTENANCE_WINDOW + Audit Log
    end
```

Design decisions are documented in [`docs/ADR/`](docs/ADR/):
- [ADR-001: Read-Only First & Human-in-the-Loop CAB Gate](docs/ADR/ADR-001-read-only-first-and-hitl-cab-gate.md)
- [ADR-002: Deterministic Policy Guardrails Outside LLM Prompt Instructions](docs/ADR/ADR-002-deterministic-policy-outside-llm.md)
- [ADR-003: Zero-Hardware Multi-Vendor Replay Inventory](docs/ADR/ADR-003-zero-hardware-replay-inventory.md)
- [ADR-004: Immutable Cross-Repo Pre-LLM Sanitizer Dependency & Deterministic MTU/MSS Engine](docs/ADR/ADR-004-cross-repo-sanitizer-and-mtu-diagnostics.md)

---

## 60-Second Zero-Hardware Quickstart

### Option A: Local with `uv`

```bash
uv sync --dev
uv run netops-mcp-server demo
```

### Option B: Docker

```bash
docker build -t netops-mcp-server .
docker run --rm netops-mcp-server
```

### Option C: Connect as an MCP Server (stdio)

```json
{
  "mcpServers": {
    "netops-mcp-server": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/netops-mcp-server", "netops-mcp-server", "serve"]
    }
  }
}
```

---

## Exposed MCP Tool Catalog

| Tool | Access Mode | Purpose |
| :--- | :--- | :--- |
| `list_inventory` | Read-Only | List managed synthetic multi-vendor devices |
| `get_bgp_health` | Read-Only | Parse BGP neighbor states & prefix counts across vendors |
| `audit_device_compliance` | Read-Only | Deterministic CIS/Zero-Trust audit with Pre-LLM secret redaction |
| `diff_cutover_snapshot` | Read-Only | Pre/Post cutover drift diff stripping volatile uptime timers |
| `check_acl_shadows` | Read-Only | Detect shadowed ACL rules & Cisco vs Huawei implicit-deny hazards |
| `diagnose_mtu_mss` | Read-Only | Compute RFC-accurate tunnel overhead, effective MTU, TCP MSS & 6-vendor CLI |
| `propose_change_plan` | CAB Gate | Run `POL-001..POL-007` checks and emit SHA-256 CAB proposal (no push) |
| `review_change_proposal` | HITL CAB | Thread-safe human CAB approve/reject with `CHG-YYYY-NNNN` enforcement |

---

## Verification

```bash
uv run ruff check .
uv run mypy src
uv run pytest --cov=netops_mcp_server --cov-report=term-missing
```

---

## Related Live Tools & Author

- **Live Browser Workbench**: [aiops.tommy133.org](https://aiops.tommy133.org)
- **Enterprise RCA & Architecture Case Studies**: [tommy133.org](https://tommy133.org)
- **Disclaimer**: See [DISCLAIMER.md](DISCLAIMER.md) — 100% synthetic RFC 5737 / RFC 1918 lab inventory with zero proprietary employer or client data.
