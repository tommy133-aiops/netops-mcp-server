"""Tests for diagnostics, zero-secret MCP tool responses, and CLI demo."""

from __future__ import annotations

import asyncio

from netops_mcp_server.cli import main
from netops_mcp_server.diagnostics import (
    analyze_acl_shadows,
    analyze_bgp_health,
    audit_device_snapshot,
    diff_cutover_snapshots,
)
from netops_mcp_server.inventory import SyntheticLabInventory
from netops_mcp_server.models import Vendor
from netops_mcp_server.server import create_mcp_server


def test_bgp_health_detects_degraded_and_healthy_devices() -> None:
    inv = SyntheticLabInventory()
    core = analyze_bgp_health(inv.get_snapshot("lab-core-sw01"))
    assert core.status == "degraded"
    assert core.healthy_peers == 1
    assert core.unhealthy_peers == 1

    fw = analyze_bgp_health(inv.get_snapshot("lab-fw-pa01"))
    assert fw.status == "healthy"
    assert fw.total_peers == 1


def test_audit_device_never_leaks_raw_secrets_to_llm() -> None:
    inv = SyntheticLabInventory()
    rep = audit_device_snapshot(inv.get_snapshot("lab-core-sw01"))
    assert rep.secrets_redacted >= 3
    for finding in rep.findings:
        assert "SyntheticLabRO2026" not in finding.evidence
        assert "045802150C2E" not in finding.evidence


def test_cutover_diff_ignores_uptime_and_flags_bgp_regression() -> None:
    before = """10.255.10.0/24 via 10.255.1.2 Gi1/0/1 FULL 02:14:11
BGP Peer 198.51.100.2 Established 3w2d Prefixes: 148
"""
    after_clean = """10.255.10.0/24 via 10.255.1.2 Gi1/0/1 FULL 00:01:05
BGP Peer 198.51.100.2 Established 00:02:10 Prefixes: 148
"""
    assert diff_cutover_snapshots(before, after_clean).verdict == "clean"

    after_regressed = """10.255.10.0/24 via 10.255.1.2 Gi1/0/1 FULL 00:01:05
BGP Peer 198.51.100.2 Idle 00:00:12 Prefixes: 0
"""
    diff = diff_cutover_snapshots(before, after_regressed)
    assert diff.verdict == "regression_blocked"
    assert len(diff.state_regressions) == 1


def test_acl_shadow_and_huawei_implicit_deny() -> None:
    cisco_acl = """permit ip any any
permit tcp 10.255.10.0 0.0.0.255 any eq 22
"""
    cisco_hits = analyze_acl_shadows(cisco_acl, Vendor.CISCO)
    assert len(cisco_hits) == 1
    assert cisco_hits[0].line == 2

    huawei_acl = "rule 5 permit tcp source 10.255.20.0 0.0.0.255 destination-port eq 443\n"
    hw_hits = analyze_acl_shadows(huawei_acl, Vendor.HUAWEI)
    assert len(hw_hits) == 1
    assert "Huawei VRP" in hw_hits[0].reason


def test_mcp_server_registers_eight_guardrailed_tools_and_demo_runs() -> None:
    mcp = create_mcp_server()
    tools = asyncio.run(mcp.list_tools())
    tool_names = {t.name for t in tools}
    assert tool_names == {
        "list_inventory",
        "get_bgp_health",
        "audit_device_compliance",
        "diff_cutover_snapshot",
        "check_acl_shadows",
        "diagnose_mtu_mss",
        "propose_change_plan",
        "review_change_proposal",
    }

    # Exercise end-to-end MCP tool calls through MCP SDK v2
    inv_res = asyncio.run(mcp.call_tool("list_inventory", {}))
    assert inv_res is not None
    bgp_res = asyncio.run(mcp.call_tool("get_bgp_health", {"device_id": "lab-core-sw01"}))
    assert bgp_res is not None
    mtu_res = asyncio.run(
        mcp.call_tool(
            "diagnose_mtu_mss",
            {"tunnel_profile": "ipsec-gcm", "outer_mtu": 1500, "nat_traversal": True},
        )
    )
    assert "1436" in str(mtu_res)
    prop_res = asyncio.run(
        mcp.call_tool(
            "propose_change_plan",
            {
                "device_id": "lab-core-sw01",
                "change_title": "MCP E2E Guardrail Check",
                "proposed_commands": ["reload"],
                "rollback_commands": ["! none"],
                "justification": "Verify blocked via MCP layer",
            },
        )
    )
    assert "blocked_by_policy" in str(prop_res)
    assert main(["demo"]) == 0
