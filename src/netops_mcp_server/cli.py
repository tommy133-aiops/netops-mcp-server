"""CLI entrypoint for netops-mcp-server (MCP stdio server + zero-hardware demo)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from netops_mcp_server import __version__
from netops_mcp_server.diagnostics import (
    analyze_bgp_health,
    audit_device_snapshot,
    diagnose_tunnel_mtu_mss,
)
from netops_mcp_server.governance import ChangeGovernanceEngine
from netops_mcp_server.guardrails import SANITIZER_BACKEND
from netops_mcp_server.inventory import SyntheticLabInventory
from netops_mcp_server.models import TunnelProfile
from netops_mcp_server.server import create_mcp_server


def _run_demo() -> int:
    inv = SyntheticLabInventory()
    gov = ChangeGovernanceEngine()

    sys.stdout.write(f"netops-mcp-server v{__version__} — Zero-Hardware Guardrailed AIOps Demo\n")
    sys.stdout.write("=" * 78 + "\n")
    sys.stdout.write(
        f"{'Device':16} {'Vendor':10} {'BGP':10} {'AuditScore':>10} {'SecretsRedacted':>16}\n"
    )
    sys.stdout.write("-" * 78 + "\n")

    for rec in inv.list_devices():
        snap = inv.get_snapshot(rec.device_id)
        bgp = analyze_bgp_health(snap)
        audit = audit_device_snapshot(snap)
        sys.stdout.write(
            f"{rec.device_id:16} {rec.vendor.value:10} {bgp.status:10} "
            f"{audit.score:10d} {audit.secrets_redacted:16d}\n"
        )

    sys.stdout.write("-" * 78 + "\n")
    # Demonstrate deterministic guardrail blocking a destructive command
    blocked = gov.propose_change(
        device_id="lab-core-sw01",
        vendor=inv.get_snapshot("lab-core-sw01").record.vendor,
        title="Unsafe AI Suggestion Demo",
        proposed_commands=["clear bgp *"],
        rollback_commands=["! no rollback"],
        justification="Demo of hard guardrail denial",
    )
    sys.stdout.write(
        f"[Guardrail Check 1] Destructive command `clear bgp *` -> {blocked.status.value} "
        f"(violations={len(blocked.policy_check.violations)})\n"
    )

    # Demonstrate safe proposal -> Human CAB approval lifecycle
    safe = gov.propose_change(
        device_id="lab-core-sw01",
        vendor=inv.get_snapshot("lab-core-sw01").record.vendor,
        title="Harden VTY to SSH-only",
        proposed_commands=["line vty 0 4", " transport input ssh"],
        rollback_commands=["line vty 0 4", " transport input telnet ssh"],
        justification="Remediate NET-003 during maintenance window",
    )
    approved = gov.review_proposal(
        proposal_id=safe.proposal_id,
        decision="approve",
        approver_id="cab-lead-hk",
        ticket_ref="CHG-2026-0142",
        reason="Verified OOB SSH reachability and rollback plan.",
    )
    sys.stdout.write(
        f"[Guardrail Check 2] Safe proposal {approved.proposal_id} -> {approved.status.value} "
        f"(ticket={approved.ticket_ref}, sha256={approved.plan_sha256[:12]}...)\n"
    )
    mtu_res = diagnose_tunnel_mtu_mss(
        TunnelProfile.GRE_IPSEC_TRANSPORT_GCM,
        outer_mtu=1500,
        nat_traversal=True,
    )
    sys.stdout.write(
        f"[Pre-LLM Sanitizer] Backend={SANITIZER_BACKEND} | "
        f"[MTU/MSS Check] GRE/IPsec Transport+NAT-T -> MTU={mtu_res.effective_mtu}, "
        f"MSSv4={mtu_res.tcp_mss_ipv4}\n"
    )
    sys.stdout.write("=" * 78 + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netops-mcp-server",
        description="Read-Only First, CAB-guardrailed MCP server for enterprise Network AIOps.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="Run MCP server over stdio transport.")
    sub.add_parser("demo", help="Run zero-hardware diagnostic & CAB guardrail demo.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "demo":
        return _run_demo()
    mcp = create_mcp_server()
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
