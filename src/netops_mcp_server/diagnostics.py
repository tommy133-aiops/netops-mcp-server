"""Deterministic multi-vendor network diagnostic analyzers (zero LLM hallucination)."""

from __future__ import annotations

import re
from typing import Literal

from netops_mcp_server.guardrails import sanitize_for_llm
from netops_mcp_server.inventory import SyntheticDeviceSnapshot
from netops_mcp_server.models import (
    AclShadowFinding,
    BgpHealthReport,
    BgpPeerStatus,
    ComplianceFinding,
    CutoverDiffReport,
    DeviceComplianceReport,
    MtuMssReport,
    OverheadComponent,
    TunnelProfile,
    Vendor,
)

# Matches Cisco/FortiGate/Huawei/PAN-OS summary rows starting with an IPv4 neighbor
_BGP_ROW_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(?:4\s+)?(\d+)\s+.*?"
    r"(Established|Idle|Active|Connect|OpenSent|OpenConfirm|\d+)\s*(\d+)?\s*$",
    re.IGNORECASE,
)

# Volatile uptime / timer patterns stripped during Pre/Post cutover drift diff
_VOLATILE_TIMER_RE = re.compile(
    r"\b(?:\d+w\d+d|\d+d\d+h|\d{1,2}:\d{2}:\d{2}|never)\b",
    re.IGNORECASE,
)

_REGRESSION_KEYWORDS_RE = re.compile(
    r"\b(?:Idle|Active|DOWN|EXSTART|INIT|Prefixes:\s*0)\b",
    re.IGNORECASE,
)


def analyze_bgp_health(snapshot: SyntheticDeviceSnapshot) -> BgpHealthReport:
    """Parse multi-vendor BGP summary text into strongly-typed health status."""
    peers: list[BgpPeerStatus] = []
    for raw_line in snapshot.bgp_summary_output.splitlines():
        m = _BGP_ROW_RE.match(raw_line)
        if not m:
            continue
        neighbor_ip = m.group(1)
        remote_as = int(m.group(2))
        state_tok = m.group(3)
        trailing_pfx = m.group(4)

        if state_tok.isdigit():
            state = "Established"
            prefixes = int(state_tok)
            healthy = prefixes > 0
            note = "" if healthy else "Established but 0 prefixes received."
        elif state_tok.lower() == "established":
            state = "Established"
            prefixes = int(trailing_pfx) if trailing_pfx and trailing_pfx.isdigit() else 0
            healthy = prefixes > 0
            note = "" if healthy else "Established but 0 prefixes received."
        else:
            state = state_tok
            prefixes = 0
            healthy = False
            note = f"Peer is not Established (current state: {state})."

        peers.append(
            BgpPeerStatus(
                neighbor_ip=neighbor_ip,
                remote_as=remote_as,
                state=state,
                prefixes_received=prefixes,
                healthy=healthy,
                note=note,
            )
        )

    total = len(peers)
    healthy_count = sum(1 for p in peers if p.healthy)
    unhealthy_count = total - healthy_count

    status: Literal["healthy", "degraded", "critical"]
    if total == 0 or healthy_count == 0:
        status = "critical"
    elif unhealthy_count > 0:
        status = "degraded"
    else:
        status = "healthy"

    return BgpHealthReport(
        device_id=snapshot.record.device_id,
        vendor=snapshot.record.vendor,
        total_peers=total,
        healthy_peers=healthy_count,
        unhealthy_peers=unhealthy_count,
        status=status,
        peers=peers,
    )


def audit_device_snapshot(snapshot: SyntheticDeviceSnapshot) -> DeviceComplianceReport:
    """Run deterministic security compliance checks with guaranteed Pre-LLM redaction."""
    sanitized_cfg, secrets_redacted = sanitize_for_llm(snapshot.running_config)
    findings: list[ComplianceFinding] = []
    lines = sanitized_cfg.splitlines()

    for idx, line in enumerate(lines, start=1):
        low = line.strip().lower()
        if not low or low.startswith(("!", "#")):
            continue

        if "snmp-server community" in low or "snmp-agent community read simple" in low:
            findings.append(
                ComplianceFinding(
                    rule_id="NET-001",
                    severity="critical",
                    title="Plaintext SNMPv1/v2c Community Detected",
                    line=idx,
                    evidence=line.strip(),
                    remediation="Migrate to SNMPv3 authPriv with management ACL restrictions.",
                )
            )

        if "permit ip any any" in low or "application any service any action allow" in low:
            findings.append(
                ComplianceFinding(
                    rule_id="NET-002",
                    severity="critical",
                    title="Overly Permissive Any-to-Any Rule",
                    line=idx,
                    evidence=line.strip(),
                    remediation="Scope CIDR/application/service ports under Zero-Trust policy.",
                )
            )

        if (
            "ip http server" in low
            or "telnet server enable" in low
            or "transport input telnet" in low
        ):
            findings.append(
                ComplianceFinding(
                    rule_id="NET-003",
                    severity="high",
                    title="Insecure Cleartext Management Protocol Enabled",
                    line=idx,
                    evidence=line.strip(),
                    remediation="Disable Telnet/HTTP; enforce SSHv2/HTTPS over OOB management VRF.",
                )
            )

    if (
        snapshot.record.vendor == Vendor.HUAWEI
        and "acl " in sanitized_cfg.lower()
        and not re.search(r"^\s*rule\s+\d+\s+deny\b", sanitized_cfg, re.I | re.M)
    ):
        findings.append(
            ComplianceFinding(
                rule_id="NET-009",
                severity="medium",
                title="Huawei VRP ACL Missing Explicit Terminal Deny",
                line=1,
                evidence="acl stanza without explicit deny rule",
                remediation="Append explicit `rule 9999 deny ip` for deterministic enforcement.",
            )
        )

    penalties = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(penalties[f.severity] for f in findings))

    return DeviceComplianceReport(
        device_id=snapshot.record.device_id,
        vendor=snapshot.record.vendor,
        score=score,
        secrets_redacted=secrets_redacted,
        findings=findings,
    )


def diff_cutover_snapshots(before_text: str, after_text: str) -> CutoverDiffReport:
    """Compare Pre/Post cutover snapshots while ignoring volatile uptime timers."""

    def _normalize(text: str) -> list[str]:
        out: list[str] = []
        for raw in text.splitlines():
            clean = _VOLATILE_TIMER_RE.sub("<TIMER>", raw.strip())
            if clean:
                out.append(re.sub(r"\s+", " ", clean))
        return out

    before_lines = _normalize(before_text)
    after_lines = _normalize(after_text)

    before_set = set(before_lines)
    after_set = set(after_lines)

    removed = [ln for ln in before_lines if ln not in after_set]
    added = [ln for ln in after_lines if ln not in before_set]

    regressions = [ln for ln in added if _REGRESSION_KEYWORDS_RE.search(ln)]

    verdict: Literal["clean", "drift_detected", "regression_blocked"]
    if regressions:
        verdict = "regression_blocked"
    elif added or removed:
        verdict = "drift_detected"
    else:
        verdict = "clean"

    return CutoverDiffReport(
        added_lines=added,
        removed_lines=removed,
        state_regressions=regressions,
        verdict=verdict,
    )


def analyze_acl_shadows(acl_text: str, vendor: Vendor) -> list[AclShadowFinding]:
    """Detect shadowed ACL entries and cross-vendor implicit-deny differences."""
    findings: list[AclShadowFinding] = []
    lines = acl_text.splitlines()
    catch_all_line: int | None = None

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        low = stripped.lower()
        if not stripped or stripped.startswith(("!", "#", "remark", "description")):
            continue

        is_rule = bool(re.match(r"^(?:rule\s+\d+\s+)?(?:permit|deny)\b", low))
        if not is_rule:
            continue

        if catch_all_line is not None:
            findings.append(
                AclShadowFinding(
                    line=idx,
                    rule=stripped,
                    reason=f"Shadowed by catch-all entry on line {catch_all_line}.",
                )
            )
            continue

        if re.search(r"\b(?:permit|deny)\s+ip\s+any\s+any\b", low) or re.match(
            r"^rule\s+(?:\d+\s+)?(?:permit|deny)\s+ip\s*$", low
        ):
            catch_all_line = idx

    if vendor == Vendor.HUAWEI and lines:
        has_deny = any(re.match(r"^\s*rule\s+\d+\s+deny\b", ln, re.I) for ln in lines)
        if not has_deny:
            findings.append(
                AclShadowFinding(
                    line=len(lines),
                    rule="<end-of-acl>",
                    reason=(
                        "Huawei VRP ACL default action depends on application context "
                        "(unlike Cisco IOS implicit deny); add explicit `rule 9999 deny ip`."
                    ),
                )
            )

    return findings


def diagnose_tunnel_mtu_mss(
    tunnel_profile: TunnelProfile,
    *,
    outer_mtu: int = 1500,
    nat_traversal: bool = False,
    outer_ipv6: bool = False,
    vlan_tag: bool = False,
) -> MtuMssReport:
    """Compute RFC-accurate tunnel overhead, effective MTU, TCP MSS, and 6-vendor CLI."""
    if outer_mtu < 576 or outer_mtu > 9216:
        raise ValueError(f"outer_mtu must be between 576 and 9216 bytes, got {outer_mtu}.")

    outer_ip = 40 if outer_ipv6 else 20
    supports_nat_t = tunnel_profile in {
        TunnelProfile.IPSEC_GCM,
        TunnelProfile.IPSEC_CBC_SHA256,
        TunnelProfile.GRE_IPSEC_TRANSPORT_GCM,
        TunnelProfile.GRE_IPSEC_TUNNEL_GCM,
    }
    nat_t_bytes = 8 if (supports_nat_t and nat_traversal) else 0
    dot1q_bytes = 4 if vlan_tag else 0

    breakdown: list[OverheadComponent] = []
    if dot1q_bytes:
        breakdown.append(OverheadComponent(label="802.1Q Tag (L2 1518B Cap)", bytes=dot1q_bytes))

    outer_label = "Outer IPv6" if outer_ipv6 else "Outer IPv4"

    if tunnel_profile == TunnelProfile.IPSEC_GCM:
        profile_name = "IPsec ESP Tunnel (AES-256-GCM, RFC 4106)"
        breakdown.append(OverheadComponent(label=outer_label, bytes=outer_ip))
        if nat_t_bytes:
            breakdown.append(OverheadComponent(label="UDP NAT-T (4500)", bytes=nat_t_bytes))
        breakdown.append(OverheadComponent(label="ESP Header + IV (8+8)", bytes=16))
        breakdown.append(OverheadComponent(label="ESP ICV + Pad/Trailer (16+4)", bytes=20))
    elif tunnel_profile == TunnelProfile.IPSEC_CBC_SHA256:
        profile_name = "IPsec ESP Tunnel (AES-256-CBC + HMAC-SHA256)"
        breakdown.append(OverheadComponent(label=outer_label, bytes=outer_ip))
        if nat_t_bytes:
            breakdown.append(OverheadComponent(label="UDP NAT-T (4500)", bytes=nat_t_bytes))
        breakdown.append(OverheadComponent(label="ESP Header + IV (8+16)", bytes=24))
        breakdown.append(OverheadComponent(label="HMAC-SHA256 + Max Pad/Trailer (16+17)", bytes=33))
    elif tunnel_profile == TunnelProfile.GRE_IPSEC_TRANSPORT_GCM:
        profile_name = "GRE over IPsec Transport Mode (AES-GCM)"
        breakdown.append(OverheadComponent(label=outer_label, bytes=outer_ip))
        if nat_t_bytes:
            breakdown.append(OverheadComponent(label="UDP NAT-T (4500)", bytes=nat_t_bytes))
        breakdown.append(OverheadComponent(label="GRE Header", bytes=4))
        breakdown.append(OverheadComponent(label="ESP AES-GCM Overhead (16+20)", bytes=36))
    elif tunnel_profile == TunnelProfile.GRE_IPSEC_TUNNEL_GCM:
        profile_name = "GRE over IPsec Tunnel Mode (AES-GCM)"
        breakdown.append(OverheadComponent(label=outer_label, bytes=outer_ip))
        if nat_t_bytes:
            breakdown.append(OverheadComponent(label="UDP NAT-T (4500)", bytes=nat_t_bytes))
        breakdown.append(OverheadComponent(label="Inner GRE Delivery IP + GRE (20+4)", bytes=24))
        breakdown.append(OverheadComponent(label="ESP AES-GCM Overhead (16+20)", bytes=36))
    elif tunnel_profile == TunnelProfile.GRE_PLAIN:
        profile_name = "GRE Tunnel (Plain)"
        breakdown.append(OverheadComponent(label=outer_label, bytes=outer_ip))
        breakdown.append(OverheadComponent(label="GRE Header", bytes=4))
    elif tunnel_profile == TunnelProfile.VXLAN:
        profile_name = "VXLAN EVPN Overlay"
        breakdown.append(OverheadComponent(label=outer_label, bytes=outer_ip))
        breakdown.append(OverheadComponent(label="UDP + VXLAN (8+8)", bytes=16))
        breakdown.append(OverheadComponent(label="Inner Ethernet Frame", bytes=14))
    elif tunnel_profile == TunnelProfile.WIREGUARD:
        profile_name = "WireGuard VPN"
        breakdown.append(OverheadComponent(label=outer_label, bytes=outer_ip))
        breakdown.append(OverheadComponent(label="UDP + WireGuard (8+32)", bytes=40))
    else:
        profile_name = "PPPoE WAN Access"
        breakdown.append(OverheadComponent(label="PPPoE + PPP (6+2)", bytes=8))

    overhead_bytes = sum(item.bytes for item in breakdown)
    effective_mtu = max(576, outer_mtu - overhead_bytes)
    tcp_mss_ipv4 = max(536, effective_mtu - 40)
    tcp_mss_ipv6 = max(536, effective_mtu - 60)

    cli_snippets = {
        "cisco": (f"interface Tunnel0\n ip mtu {effective_mtu}\n ip tcp adjust-mss {tcp_mss_ipv4}"),
        "huawei": (f"interface Tunnel0/0/0\n mtu {effective_mtu}\n tcp adjust-mss {tcp_mss_ipv4}"),
        "juniper": (
            f"set interfaces st0 unit 0 family inet mtu {effective_mtu}\n"
            f"set security flow tcp-mss ipsec-vpn mss {tcp_mss_ipv4}"
        ),
        # PAN-OS computes MSS = Interface_MTU - ipv4-mss-adjustment; use 40 to avoid double-clamping
        "paloalto": (
            f"set network interface tunnel units tunnel.1 mtu {effective_mtu}\n"
            "set network interface tunnel units tunnel.1 adjust-tcp-mss enable yes\n"
            "set network interface tunnel units tunnel.1 adjust-tcp-mss ipv4-mss-adjustment 40"
        ),
        "fortigate": (
            "config system interface\n"
            '  edit "vpn-tunnel"\n'
            "    set mtu-override enable\n"
            f"    set mtu {effective_mtu}\n"
            f"    set tcp-mss {tcp_mss_ipv4}\n"
            "  next\n"
            "end"
        ),
        "f5": (
            f"tmsh create ltm profile tcp tcp_tunnel_clamped "
            f"defaults-from tcp-wan-optimized proxy-mss enabled\n"
            f"tmsh modify net tunnels tunnel tun_edge mtu {effective_mtu}"
        ),
    }

    return MtuMssReport(
        tunnel_profile=tunnel_profile,
        profile_name=profile_name,
        outer_mtu=outer_mtu,
        overhead_bytes=overhead_bytes,
        effective_mtu=effective_mtu,
        tcp_mss_ipv4=tcp_mss_ipv4,
        tcp_mss_ipv6=tcp_mss_ipv6,
        supports_nat_t=supports_nat_t,
        nat_t_applied=nat_t_bytes > 0,
        outer_ipv6=outer_ipv6,
        vlan_tag=vlan_tag,
        breakdown=breakdown,
        cli_snippets=cli_snippets,
    )
