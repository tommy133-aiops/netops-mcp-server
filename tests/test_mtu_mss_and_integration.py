"""Tests for zero-leak-netaudit@v0.2.0 integration and diagnose_mtu_mss calculator."""

from __future__ import annotations

import pytest
import zero_leak_netaudit

from netops_mcp_server.diagnostics import diagnose_tunnel_mtu_mss
from netops_mcp_server.guardrails import SANITIZER_BACKEND, sanitize_for_llm
from netops_mcp_server.models import TunnelProfile


def test_zero_leak_netaudit_v020_is_active_pre_llm_backend() -> None:
    assert SANITIZER_BACKEND == "zero-leak-netaudit"
    assert zero_leak_netaudit.__version__ == "0.2.0"

    # Palo Alto XML <phash> redaction is handled natively by zero-leak-netaudit
    raw_xml = '<entry name="admin"><phash>$1$SyntheticXmlHash020</phash></entry>'
    sanitized, count = sanitize_for_llm(raw_xml)
    assert count == 1
    assert "<phash><REDACTED_PAN_XML_SECRET></phash>" in sanitized
    assert "$1$SyntheticXmlHash020" not in sanitized


@pytest.mark.parametrize(
    ("profile", "outer_mtu", "nat_t", "outer_v6", "vlan", "exp_ovh", "exp_mtu", "exp_mss4"),
    [
        (TunnelProfile.IPSEC_GCM, 1500, False, False, False, 56, 1444, 1404),
        (TunnelProfile.IPSEC_GCM, 1500, True, False, False, 64, 1436, 1396),
        (TunnelProfile.IPSEC_CBC_SHA256, 1500, True, False, False, 85, 1415, 1375),
        (TunnelProfile.GRE_IPSEC_TRANSPORT_GCM, 1500, False, False, False, 60, 1440, 1400),
        (TunnelProfile.GRE_IPSEC_TUNNEL_GCM, 1500, False, False, False, 80, 1420, 1380),
        (TunnelProfile.GRE_PLAIN, 1500, False, False, False, 24, 1476, 1436),
        (TunnelProfile.VXLAN, 1500, False, False, False, 50, 1450, 1410),
        (TunnelProfile.VXLAN, 9000, False, True, True, 74, 8926, 8886),
        (TunnelProfile.WIREGUARD, 1500, False, False, False, 60, 1440, 1400),
        (TunnelProfile.PPPOE, 1500, True, False, False, 8, 1492, 1452),
    ],
)
def test_mtu_mss_exact_byte_math_across_profiles(
    profile: TunnelProfile,
    outer_mtu: int,
    nat_t: bool,
    outer_v6: bool,
    vlan: bool,
    exp_ovh: int,
    exp_mtu: int,
    exp_mss4: int,
) -> None:
    rep = diagnose_tunnel_mtu_mss(
        profile,
        outer_mtu=outer_mtu,
        nat_traversal=nat_t,
        outer_ipv6=outer_v6,
        vlan_tag=vlan,
    )
    assert rep.overhead_bytes == exp_ovh
    assert rep.effective_mtu == exp_mtu
    assert rep.tcp_mss_ipv4 == exp_mss4
    assert rep.tcp_mss_ipv6 == max(536, exp_mtu - 60)
    assert sum(b.bytes for b in rep.breakdown) == exp_ovh


def test_gre_transport_vs_tunnel_delta_and_paloalto_no_double_clamping() -> None:
    transport = diagnose_tunnel_mtu_mss(TunnelProfile.GRE_IPSEC_TRANSPORT_GCM)
    tunnel = diagnose_tunnel_mtu_mss(TunnelProfile.GRE_IPSEC_TUNNEL_GCM)
    assert tunnel.overhead_bytes - transport.overhead_bytes == 20

    # All 6 vendors present and PAN-OS uses ipv4-mss-adjustment 40 (no double-clamping)
    assert set(transport.cli_snippets) == {
        "cisco",
        "huawei",
        "juniper",
        "paloalto",
        "fortigate",
        "f5",
    }
    assert f"mtu {transport.effective_mtu}" in transport.cli_snippets["paloalto"]
    assert "ipv4-mss-adjustment 40" in transport.cli_snippets["paloalto"]


def test_invalid_outer_mtu_rejected() -> None:
    with pytest.raises(ValueError, match="between 576 and 9216"):
        diagnose_tunnel_mtu_mss(TunnelProfile.IPSEC_GCM, outer_mtu=400)
    with pytest.raises(ValueError, match="between 576 and 9216"):
        diagnose_tunnel_mtu_mss(TunnelProfile.VXLAN, outer_mtu=12000)
