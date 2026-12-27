"""Thread-safe Human-in-the-Loop (HITL) CAB Change Governance Engine."""

from __future__ import annotations

import hashlib
import re
import threading
from datetime import UTC, datetime
from typing import Literal

from netops_mcp_server.guardrails import evaluate_command_policy
from netops_mcp_server.models import (
    AuditLogEntry,
    ChangeProposal,
    ChangeStatus,
    Vendor,
)

_TICKET_RE = re.compile(r"^(?:CHG|CAB|INC)-\d{4}-\d{3,6}$")

_PRE_CHECKS_BY_VENDOR: dict[Vendor, list[str]] = {
    Vendor.CISCO: [
        "show bgp ipv4 unicast summary",
        "show ip ospf neighbor",
        "show running-config | redirect flash:pre-change.cfg",
    ],
    Vendor.HUAWEI: [
        "display bgp peer",
        "display ospf peer brief",
        "save pre-change.cfg",
    ],
    Vendor.PALOALTO: [
        "show high-availability state",
        "show routing protocol bgp peer",
        "save config to pre-change.xml",
    ],
    Vendor.FORTIGATE: [
        "get system ha status",
        "get router info bgp summary",
        "execute backup config flash pre-change",
    ],
    Vendor.JUNIPER: [
        "show chassis cluster status",
        "show bgp summary",
        "show configuration | save /var/tmp/pre-change.conf",
    ],
    Vendor.F5: [
        "tmsh show cm sync-status",
        "tmsh show ltm pool",
        "tmsh save sys ucs /var/local/ucs/pre-change.ucs",
    ],
}


class ChangeGovernanceEngine:
    """Thread-safe CAB approval state machine with append-only audit logging.

    Enforces:
      - Deterministic high-risk CLI policy gate prior to proposal acceptance.
      - Strict concurrency lock preventing double-approval or approve-after-reject races.
      - Mandatory CAB ticket format (`CHG-YYYY-NNNN`) and non-empty approver identity.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._proposals: dict[str, ChangeProposal] = {}
        self._audit_log: list[AuditLogEntry] = []

    @staticmethod
    def _now_utc() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _record_audit(self, actor: str, action: str, proposal_id: str, detail: str) -> None:
        self._audit_log.append(
            AuditLogEntry(
                timestamp_utc=self._now_utc(),
                actor=actor,
                action=action,
                proposal_id=proposal_id,
                detail=detail,
            )
        )

    def propose_change(
        self,
        *,
        device_id: str,
        vendor: Vendor,
        title: str,
        proposed_commands: list[str],
        rollback_commands: list[str],
        justification: str,
        requester: str = "ai-agent",
    ) -> ChangeProposal:
        policy = evaluate_command_policy(proposed_commands, rollback_commands)
        status = (
            ChangeStatus.PENDING_CAB_APPROVAL if policy.allowed else ChangeStatus.BLOCKED_BY_POLICY
        )

        canonical = "\n".join([device_id, title, *proposed_commands, "---", *rollback_commands])
        plan_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        pre_checks = list(_PRE_CHECKS_BY_VENDOR.get(vendor, ["capture pre-change snapshot"]))
        post_checks = [
            *pre_checks[:2],
            "Run diff_cutover_snapshot(pre, post) and confirm verdict != regression_blocked",
        ]

        with self._lock:
            self._seq += 1
            proposal_id = f"PROP-{self._seq:04d}"
            proposal = ChangeProposal(
                proposal_id=proposal_id,
                device_id=device_id,
                vendor=vendor,
                title=title.strip(),
                justification=justification.strip(),
                status=status,
                plan_sha256=plan_sha,
                proposed_commands=list(proposed_commands),
                rollback_commands=list(rollback_commands),
                pre_checks=pre_checks,
                post_checks=post_checks,
                policy_check=policy,
                created_at_utc=self._now_utc(),
            )
            self._proposals[proposal_id] = proposal
            self._record_audit(
                actor=requester,
                action="propose_change",
                proposal_id=proposal_id,
                detail=f"status={status.value} violations={len(policy.violations)}",
            )
            return proposal

    def review_proposal(
        self,
        *,
        proposal_id: str,
        decision: Literal["approve", "reject"],
        approver_id: str,
        ticket_ref: str,
        reason: str,
    ) -> ChangeProposal:
        clean_approver = approver_id.strip()
        clean_ticket = ticket_ref.strip().upper()
        if not clean_approver or clean_approver.lower() in {"ai", "ai-agent", "llm", "bot"}:
            raise ValueError(
                "Human CAB approver identity is required; AI agents cannot self-approve changes."
            )
        if not _TICKET_RE.match(clean_ticket):
            raise ValueError(
                f"Invalid CAB ticket reference `{ticket_ref}`. Expected format: `CHG-2026-0142`."
            )

        with self._lock:
            existing = self._proposals.get(proposal_id)
            if existing is None:
                raise KeyError(f"Unknown proposal_id `{proposal_id}`.")

            if existing.status != ChangeStatus.PENDING_CAB_APPROVAL:
                raise RuntimeError(
                    f"Proposal `{proposal_id}` cannot be reviewed in state "
                    f"`{existing.status.value}`."
                )

            next_status = (
                ChangeStatus.APPROVED_FOR_WINDOW if decision == "approve" else ChangeStatus.REJECTED
            )
            updated = existing.model_copy(
                update={
                    "status": next_status,
                    "ticket_ref": clean_ticket,
                    "approver_id": clean_approver,
                    "review_reason": reason.strip(),
                    "reviewed_at_utc": self._now_utc(),
                }
            )
            self._proposals[proposal_id] = updated
            self._record_audit(
                actor=clean_approver,
                action=f"cab_{decision}",
                proposal_id=proposal_id,
                detail=f"ticket={clean_ticket} status={next_status.value}",
            )
            return updated

    def get_proposal(self, proposal_id: str) -> ChangeProposal:
        with self._lock:
            if proposal_id not in self._proposals:
                raise KeyError(f"Unknown proposal_id `{proposal_id}`.")
            return self._proposals[proposal_id]

    def get_audit_log(self) -> list[AuditLogEntry]:
        with self._lock:
            return list(self._audit_log)
