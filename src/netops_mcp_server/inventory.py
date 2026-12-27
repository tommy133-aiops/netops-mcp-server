"""Zero-hardware synthetic multi-vendor replay inventory (strictly RFC 5737 / RFC 1918)."""

from __future__ import annotations

from dataclasses import dataclass

from netops_mcp_server.models import DeviceRecord, Vendor


@dataclass(frozen=True)
class SyntheticDeviceSnapshot:
    """Bundled synthetic device state for deterministic offline verification."""

    record: DeviceRecord
    running_config: str
    bgp_summary_output: str


class SyntheticLabInventory:
    """Read-only replay backend simulating a 4-vendor enterprise campus & WAN fabric."""

    def __init__(self) -> None:
        self._devices: dict[str, SyntheticDeviceSnapshot] = {
            "lab-core-sw01": SyntheticDeviceSnapshot(
                record=DeviceRecord(
                    device_id="lab-core-sw01",
                    hostname="LAB-CORE-SW01",
                    vendor=Vendor.CISCO,
                    role="core-routing",
                    site="LAB-DC1",
                    mgmt_ip="10.255.0.11",
                    asn=65010,
                ),
                running_config="""hostname LAB-CORE-SW01
enable secret 9 $9$SyntheticScryptHash001
snmp-server community SyntheticLabRO2026 RO
ip http server
!
router bgp 65010
 neighbor 198.51.100.2 remote-as 64500
 neighbor 198.51.100.2 password 7 045802150C2E
!
ip access-list extended MGMT_IN
 permit ip any any
 permit tcp 10.255.10.0 0.0.0.255 any eq 22
line vty 0 4
 transport input telnet ssh
""",
                bgp_summary_output=(
                    "Neighbor        V   AS   MsgRcvd MsgSent Up/Down  State/PfxRcd\n"
                    "198.51.100.2    4 64500  1420    1418    3w2d     148\n"
                    "198.51.100.6    4 64501   110     112    00:04:12 Idle\n"
                ),
            ),
            "lab-dist-hw01": SyntheticDeviceSnapshot(
                record=DeviceRecord(
                    device_id="lab-dist-hw01",
                    hostname="LAB-DIST-HW01",
                    vendor=Vendor.HUAWEI,
                    role="distribution-switch",
                    site="LAB-DC1",
                    mgmt_ip="10.255.0.12",
                    asn=65011,
                ),
                running_config="""sysname LAB-DIST-HW01
telnet server enable
aaa
 local-user netops password irreversible-cipher $1c$SyntheticHuaweiHash9988$
snmp-agent community read cipher %^%#J8kL2mN9pQ4rS7tU1vW3xY5zA6bC8dE0%^%#
!
acl number 3001
 rule 5 permit tcp source 10.255.20.0 0.0.0.255 destination-port eq 443
""",
                bgp_summary_output=(
                    "Peer            V   AS   MsgRcvd MsgSent Up/Down  State        PrefRcv\n"
                    "10.255.1.1      4 65010  8912    8904    12d04h   Established  64\n"
                    "10.255.1.5      4 65012    12      15    00:01:08 Active       0\n"
                ),
            ),
            "lab-fw-pa01": SyntheticDeviceSnapshot(
                record=DeviceRecord(
                    device_id="lab-fw-pa01",
                    hostname="LAB-FW-PA01",
                    vendor=Vendor.PALOALTO,
                    role="perimeter-firewall",
                    site="LAB-DMZ",
                    mgmt_ip="10.255.0.21",
                    asn=65020,
                ),
                running_config=(
                    "set deviceconfig system hostname LAB-FW-PA01\n"
                    "set shared ike gateway IKE-PEER authentication pre-shared-key key "
                    "-AQ==EXAMPLE-DEMO-KEY-001\n"
                    "set network interface ethernet ethernet1/1 layer3 ip 203.0.113.14/29\n"
                    "set rulebase security rules ALLOW_TEMP from untrust to dmz source any "
                    "destination 10.255.90.10 application any service any action allow\n"
                ),
                bgp_summary_output="""Peer            AS      State         Prefixes
203.0.113.9     64502   Established   22
""",
            ),
            "lab-wan-fgt01": SyntheticDeviceSnapshot(
                record=DeviceRecord(
                    device_id="lab-wan-fgt01",
                    hostname="LAB-WAN-FGT01",
                    vendor=Vendor.FORTIGATE,
                    role="sdwan-edge",
                    site="LAB-BR1",
                    mgmt_ip="10.255.0.31",
                    asn=65030,
                ),
                running_config="""config system global
  set hostname "LAB-WAN-FGT01"
end
config vpn ipsec phase1-interface
  edit "VPN_LAB_HQ"
    set remote-gw 192.0.2.10
    set psksecret ENC AAAA9xK2mP7qR4sT8uV1wX3yZ==
    set proposal aes256-sha256
  next
end
""",
                bgp_summary_output=(
                    "Neighbor        V   AS   MsgRcvd MsgSent Up/Down  State/PfxRcd\n"
                    "192.0.2.1       4 64503  3102    3099    5d11h    18\n"
                ),
            ),
        }

    def list_devices(self) -> list[DeviceRecord]:
        return [snap.record for snap in self._devices.values()]

    def get_snapshot(self, device_id: str) -> SyntheticDeviceSnapshot:
        key = device_id.strip().lower()
        if key not in self._devices:
            known = ", ".join(sorted(self._devices))
            raise KeyError(f"Unknown device_id `{device_id}`. Available devices: {known}")
        return self._devices[key]
