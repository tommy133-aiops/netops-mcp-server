"""Tests for thread-safe CAB governance, separation of duties, and concurrency locks."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from netops_mcp_server.governance import ChangeGovernanceEngine
from netops_mcp_server.models import ChangeStatus, Vendor


def test_cab_happy_path_and_audit_log() -> None:
    gov = ChangeGovernanceEngine()
    prop = gov.propose_change(
        device_id="lab-core-sw01",
        vendor=Vendor.CISCO,
        title="Enforce SSHv2 on VTY",
        proposed_commands=["line vty 0 4", " transport input ssh"],
        rollback_commands=["line vty 0 4", " transport input telnet ssh"],
        justification="Remediate management-plane audit finding",
    )
    assert prop.status == ChangeStatus.PENDING_CAB_APPROVAL
    assert len(prop.plan_sha256) == 64

    approved = gov.review_proposal(
        proposal_id=prop.proposal_id,
        decision="approve",
        approver_id="principal-net-arch",
        ticket_ref="CHG-2026-0142",
        reason="Verified OOB path",
    )
    assert approved.status == ChangeStatus.APPROVED_FOR_WINDOW
    assert approved.ticket_ref == "CHG-2026-0142"
    assert len(gov.get_audit_log()) == 2


def test_ai_self_approval_and_invalid_ticket_rejected() -> None:
    gov = ChangeGovernanceEngine()
    prop = gov.propose_change(
        device_id="lab-core-sw01",
        vendor=Vendor.CISCO,
        title="Add NTP server",
        proposed_commands=["ntp server 10.255.0.10"],
        rollback_commands=["no ntp server 10.255.0.10"],
        justification="Sync syslog timestamps",
    )

    with pytest.raises(ValueError, match="Human CAB approver"):
        gov.review_proposal(
            proposal_id=prop.proposal_id,
            decision="approve",
            approver_id="ai-agent",
            ticket_ref="CHG-2026-0100",
            reason="Self approval attempt",
        )

    with pytest.raises(ValueError, match="Invalid CAB ticket"):
        gov.review_proposal(
            proposal_id=prop.proposal_id,
            decision="approve",
            approver_id="cab-lead",
            ticket_ref="TICKET-99",
            reason="Bad ticket format",
        )


def test_blocked_proposal_cannot_be_approved() -> None:
    gov = ChangeGovernanceEngine()
    prop = gov.propose_change(
        device_id="lab-core-sw01",
        vendor=Vendor.CISCO,
        title="Forbidden Reset",
        proposed_commands=["write erase"],
        rollback_commands=["! impossible"],
        justification="Negative test",
    )
    assert prop.status == ChangeStatus.BLOCKED_BY_POLICY

    with pytest.raises(RuntimeError, match="cannot be reviewed"):
        gov.review_proposal(
            proposal_id=prop.proposal_id,
            decision="approve",
            approver_id="cab-lead",
            ticket_ref="CHG-2026-0200",
            reason="Should fail",
        )


def test_concurrent_review_race_allows_only_one_winner() -> None:
    gov = ChangeGovernanceEngine()
    prop = gov.propose_change(
        device_id="lab-dist-hw01",
        vendor=Vendor.HUAWEI,
        title="Add explicit terminal ACL deny",
        proposed_commands=["acl number 3001", " rule 9999 deny ip"],
        rollback_commands=["acl number 3001", " undo rule 9999"],
        justification="Deterministic Huawei ACL hygiene",
    )

    def _attempt(idx: int) -> str:
        try:
            res = gov.review_proposal(
                proposal_id=prop.proposal_id,
                decision="approve" if idx % 2 == 0 else "reject",
                approver_id=f"approver-{idx}",
                ticket_ref=f"CHG-2026-100{idx}",
                reason="Concurrent review test",
            )
            return f"ok:{res.status.value}"
        except RuntimeError:
            return "locked_out"

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_attempt, range(8)))

    winners = [o for o in outcomes if o.startswith("ok:")]
    assert len(winners) == 1
    assert outcomes.count("locked_out") == 7
