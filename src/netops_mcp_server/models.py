"""Strongly-typed Pydantic v2 schemas for MCP tool inputs, outputs, and CAB governance."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field


class Vendor(StrEnum):
    """Supported enterprise network operating systems."""

    CISCO = "cisco"
    HUAWEI = "huawei"
    JUNIPER = "juniper"
    PALOALTO = "paloalto"
    FORTIGATE = "fortigate"
    F5 = "f5"


class ChangeStatus(StrEnum):
    """Deterministic CAB approval lifecycle states."""

    BLOCKED_BY_POLICY = "blocked_by_policy"
    PENDING_CAB_APPROVAL = "pending_cab_approval"
    APPROVED_FOR_WINDOW = "approved_for_maintenance_window"
    REJECTED = "rejected"


class DeviceRecord(BaseModel):
    """Managed device metadata (strictly synthetic RFC 5737/1918 lab inventory)."""

    device_id: str
    hostname: str
    vendor: Vendor
    role: str
    site: str
    mgmt_ip: str
    asn: int


class BgpPeerStatus(BaseModel):
    """Single parsed BGP neighbor record."""

    neighbor_ip: str
    remote_as: int
    state: str
    prefixes_received: int
    healthy: bool
    note: str = ""


class BgpHealthReport(BaseModel):
    """Deterministic BGP neighbor health summary."""

    device_id: str
    vendor: Vendor
    total_peers: int
    healthy_peers: int
    unhealthy_peers: int
    status: Literal["healthy", "degraded", "critical"]
    peers: list[BgpPeerStatus]


class ComplianceFinding(BaseModel):
    """Single deterministic compliance finding with pre-sanitized evidence."""

    rule_id: str
    severity: Literal["critical", "high", "medium", "low"]
    title: str
    line: int
    evidence: str
    remediation: str


class DeviceComplianceReport(BaseModel):
    """Pre-LLM sanitized device compliance output."""

    device_id: str
    vendor: Vendor
    score: int = Field(ge=0, le=100)
    secrets_redacted: int
    findings: list[ComplianceFinding]


class CutoverDiffReport(BaseModel):
    """Pre/Post cutover snapshot drift summary (ignores volatile uptime counters)."""

    added_lines: list[str]
    removed_lines: list[str]
    state_regressions: list[str]
    verdict: Literal["clean", "drift_detected", "regression_blocked"]


class AclShadowFinding(BaseModel):
    """Detected ACL shadow rule or cross-vendor implicit-deny hazard."""

    line: int
    rule: str
    reason: str


class TunnelProfile(StrEnum):
    """Supported enterprise encapsulation profiles for MTU/MSS diagnostics."""

    IPSEC_GCM = "ipsec_gcm"
    IPSEC_CBC_SHA256 = "ipsec_cbc_sha256"
    GRE_IPSEC_TRANSPORT_GCM = "gre_ipsec_transport_gcm"
    GRE_IPSEC_TUNNEL_GCM = "gre_ipsec_tunnel_gcm"
    GRE_PLAIN = "gre_plain"
    VXLAN = "vxlan"
    WIREGUARD = "wireguard"
    PPPOE = "pppoe"


class OverheadComponent(BaseModel):
    """Single packet-header overhead contributor in bytes."""

    label: str
    bytes: int


class MtuMssReport(BaseModel):
    """Deterministic tunnel overhead, effective MTU, TCP MSS, and multi-vendor CLI output."""

    tunnel_profile: TunnelProfile
    profile_name: str
    outer_mtu: int = Field(ge=576, le=9216)
    overhead_bytes: int
    effective_mtu: int
    tcp_mss_ipv4: int
    tcp_mss_ipv6: int
    supports_nat_t: bool
    nat_t_applied: bool
    outer_ipv6: bool
    vlan_tag: bool
    breakdown: list[OverheadComponent]
    cli_snippets: dict[str, str]


class PolicyViolation(BaseModel):
    """Blocked command caught by the deterministic policy engine."""

    command: str
    rule_id: str
    reason: str


class PolicyCheckResult(BaseModel):
    """Result of evaluating proposed CLI commands against enterprise guardrails."""

    allowed: bool
    violations: list[PolicyViolation] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class AuditLogEntry(BaseModel):
    """Append-only governance audit record."""

    timestamp_utc: str
    actor: str
    action: str
    proposal_id: str
    detail: str


class ChangeProposal(BaseModel):
    """Immutable CAB change artifact; never auto-pushed by an LLM."""

    proposal_id: str
    device_id: str
    vendor: Vendor
    title: str
    justification: str
    status: ChangeStatus
    plan_sha256: str
    proposed_commands: list[str]
    rollback_commands: list[str]
    pre_checks: list[str]
    post_checks: list[str]
    policy_check: PolicyCheckResult
    ticket_ref: str | None = None
    approver_id: str | None = None
    review_reason: str | None = None
    created_at_utc: str
    reviewed_at_utc: str | None = None
