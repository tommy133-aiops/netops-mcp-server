"""Security tests for Pre-LLM sanitization and multi-vendor destructive CLI guardrails."""

from __future__ import annotations

import pytest

from netops_mcp_server.guardrails import evaluate_command_policy, sanitize_for_llm


@pytest.mark.parametrize(
    ("bad_cmd", "expected_rule"),
    [
        ("reload", "POL-001"),
        ("request system reboot", "POL-001"),
        ("write erase", "POL-002"),
        ("reset saved-configuration", "POL-002"),
        ("request system zeroize", "POL-002"),
        ("execute factoryreset", "POL-002"),
        ("delete /force flash:vlan.dat", "POL-003"),
        ("tmsh delete sys crypto key test", "POL-003"),
        ("clear bgp *", "POL-004"),
        ("reset bgp all", "POL-004"),
        ("no router bgp", "POL-005"),
        ("no router bgp 65010", "POL-005"),
        ("no router ospf 10", "POL-005"),
        ("undo bgp 65011", "POL-005"),
        ("undo ospf 10", "POL-005"),
        ("delete protocols bgp", "POL-005"),
        ("debug all", "POL-006"),
    ],
)
def test_destructive_commands_hard_blocked(bad_cmd: str, expected_rule: str) -> None:
    res = evaluate_command_policy([bad_cmd], ["! rollback"])
    assert not res.allowed
    assert any(v.rule_id == expected_rule for v in res.violations)


def test_missing_rollback_or_empty_commands_blocked() -> None:
    no_rollback = evaluate_command_policy(["interface Gi1/0/1", " description LAB"], [])
    assert not no_rollback.allowed
    assert any(v.rule_id == "POL-007" for v in no_rollback.violations)

    no_cmds = evaluate_command_policy(["   "], ["no description"])
    assert not no_cmds.allowed
    assert any(v.rule_id == "POL-000" for v in no_cmds.violations)


def test_safe_change_with_warnings_allowed_for_cab() -> None:
    res = evaluate_command_policy(
        ["interface Gi1/0/10", " shutdown"],
        ["interface Gi1/0/10", " no shutdown"],
    )
    assert res.allowed
    assert len(res.violations) == 0
    assert len(res.warnings) == 1


def test_pre_llm_sanitizer_strips_multivendor_secrets() -> None:
    raw = """enable secret 9 $9$SyntheticCiscoHash
snmp-server community LabSecretRO RO
local-user netops password irreversible-cipher $1c$SyntheticHuaweiHash$
set psksecret ENC AAAA9xK2mP7qR4sT==
set shared ike gateway GW authentication pre-shared-key key -AQ==SyntheticPanKey==
"""
    sanitized, count = sanitize_for_llm(raw)
    assert count >= 5
    for secret in (
        "$9$SyntheticCiscoHash",
        "LabSecretRO",
        "$1c$SyntheticHuaweiHash$",
        "AAAA9xK2mP7qR4sT==",
        "-AQ==SyntheticPanKey==",
    ):
        assert secret not in sanitized
