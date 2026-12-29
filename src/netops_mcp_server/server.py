"""MCP SDK v2 server exposing Read-Only NetOps diagnostics and HITL CAB governance tools."""

from __future__ import annotations

from typing import Any, Literal

from mcp.server.mcpserver import MCPServer

from netops_mcp_server.diagnostics import (
    analyze_acl_shadows,
    analyze_bgp_health,
    audit_device_snapshot,
    diagnose_tunnel_mtu_mss,
    diff_cutover_snapshots,
)
from netops_mcp_server.governance import ChangeGovernanceEngine
from netops_mcp_server.inventory import SyntheticLabInventory
from netops_mcp_server.models import TunnelProfile, Vendor


def create_mcp_server(
    inventory: SyntheticLabInventory | None = None,
    governance: ChangeGovernanceEngine | None = None,
) -> MCPServer:
    """Construct a configured Read-Only First + CAB-Guardrailed MCP v2 server."""
    inv = inventory or SyntheticLabInventory()
    gov = governance or ChangeGovernanceEngine()

    mcp = MCPServer(
        name="netops-mcp-server",
        version="0.1.0",
        instructions=(
            "Enterprise Network AIOps MCP Server. All diagnostic tools are strictly Read-Only "
            "and pre-sanitized. Configuration changes are NEVER pushed directly; they must pass "
            "deterministic policy checks and Human-in-the-Loop CAB approval."
        ),
    )

    @mcp.tool()
    def list_inventory() -> list[dict[str, Any]]:
        """List managed synthetic multi-vendor network devices (Read-Only)."""
        return [d.model_dump() for d in inv.list_devices()]

    @mcp.tool()
    def get_bgp_health(device_id: str) -> dict[str, Any]:
        """Inspect BGP neighbor health and received prefix counts for a device (Read-Only)."""
        snap = inv.get_snapshot(device_id)
        return analyze_bgp_health(snap).model_dump()

    @mcp.tool()
    def audit_device_compliance(device_id: str) -> dict[str, Any]:
        """Run deterministic CIS/Zero-Trust audit with automatic Pre-LLM secret redaction."""
        snap = inv.get_snapshot(device_id)
        return audit_device_snapshot(snap).model_dump()

    @mcp.tool()
    def diff_cutover_snapshot(before_snapshot: str, after_snapshot: str) -> dict[str, Any]:
        """Compare Pre/Post cutover snapshots while ignoring volatile uptime timers."""
        return diff_cutover_snapshots(before_snapshot, after_snapshot).model_dump()

    @mcp.tool()
    def check_acl_shadows(acl_text: str, vendor: str = "cisco") -> list[dict[str, Any]]:
        """Detect shadowed ACL rules and cross-vendor implicit-deny hazards."""
        resolved_vendor = Vendor(vendor.lower())
        return [item.model_dump() for item in analyze_acl_shadows(acl_text, resolved_vendor)]

    @mcp.tool()
    def diagnose_mtu_mss(
        tunnel_profile: str,
        outer_mtu: int = 1500,
        nat_traversal: bool = False,
        outer_ipv6: bool = False,
        vlan_tag: bool = False,
    ) -> dict[str, Any]:
        """Compute deterministic tunnel overhead, effective MTU, TCP MSS, and 6-vendor CLI."""
        normalized = tunnel_profile.strip().lower().replace("-", "_")
        profile = TunnelProfile(normalized)
        return diagnose_tunnel_mtu_mss(
            profile,
            outer_mtu=outer_mtu,
            nat_traversal=nat_traversal,
            outer_ipv6=outer_ipv6,
            vlan_tag=vlan_tag,
        ).model_dump()

    @mcp.tool()
    def propose_change_plan(
        device_id: str,
        change_title: str,
        proposed_commands: list[str],
        rollback_commands: list[str],
        justification: str,
    ) -> dict[str, Any]:
        """Submit a proposed change to deterministic policy checks and CAB approval queue.

        Never executes commands on live devices.
        """
        snap = inv.get_snapshot(device_id)
        proposal = gov.propose_change(
            device_id=snap.record.device_id,
            vendor=snap.record.vendor,
            title=change_title,
            proposed_commands=proposed_commands,
            rollback_commands=rollback_commands,
            justification=justification,
        )
        return proposal.model_dump()

    @mcp.tool()
    def review_change_proposal(
        proposal_id: str,
        decision: Literal["approve", "reject"],
        approver_id: str,
        ticket_ref: str,
        reason: str,
    ) -> dict[str, Any]:
        """Record a Human-in-the-Loop CAB approval/rejection decision with concurrency locking."""
        updated = gov.review_proposal(
            proposal_id=proposal_id,
            decision=decision,
            approver_id=approver_id,
            ticket_ref=ticket_ref,
            reason=reason,
        )
        return updated.model_dump()

    return mcp
