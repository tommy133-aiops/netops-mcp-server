"""Deterministic Pre-LLM sanitization and high-risk CLI policy guardrails.

Never allows an LLM agent to leak raw device credentials into tool responses
or propose destructive maintenance commands without hard deterministic denial.
"""

from __future__ import annotations

import re

from netops_mcp_server.models import PolicyCheckResult, PolicyViolation

# Destructive multi-vendor commands that are ALWAYS hard-blocked from AI change proposals.
_BLOCKED_COMMAND_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "POL-001",
        re.compile(r"^\s*(?:reload|reboot|request\s+system\s+(?:reboot|halt|power-off))\b", re.I),
        "Device reboot/reload commands are strictly prohibited in automated change proposals.",
    ),
    (
        "POL-002",
        re.compile(
            r"^\s*(?:write\s+erase|erase\s+startup-config|reset\s+saved-configuration"
            r"|request\s+system\s+zeroize|execute\s+factoryreset\w*)\b",
            re.I,
        ),
        "Configuration wipe / factory-reset commands are strictly prohibited.",
    ),
    (
        "POL-003",
        re.compile(
            r"^\s*(?:delete\s+(?:/force\s+)?(?:flash:|bootflash:|nvram:|disk0:)"
            r"|format\s+(?:flash:|bootflash:)|tmsh\s+delete\s+sys\b)\b",
            re.I,
        ),
        "Filesystem deletion or system-level destructive deletion is strictly prohibited.",
    ),
    (
        "POL-004",
        re.compile(r"^\s*(?:clear\s+(?:ip\s+)?bgp\s+\*(?:\s|$)|reset\s+bgp\s+all\b)", re.I),
        "Hard global BGP session reset (`clear bgp *` / `reset bgp all`) causes full outage; "
        "use per-peer `soft in/out` instead.",
    ),
    (
        "POL-005",
        re.compile(
            r"^\s*(?:(?:no\s+router\s+(?:bgp|ospf)|undo\s+(?:bgp|ospf))(?:\s+\d+)?"
            r"|delete\s+protocols\s+(?:bgp|ospf))\s*$",
            re.I,
        ),
        "Dropping an entire dynamic routing process requires offline emergency procedure.",
    ),
    (
        "POL-006",
        re.compile(r"^\s*debug\s+all\b", re.I),
        "`debug all` can exhaust control-plane CPU and crash production routers.",
    ),
)

_WARNING_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bshutdown\b", re.I),
        "Interface shutdown detected; verify redundant path / HA failover in Pre-Check.",
    ),
    (
        re.compile(r"\bpermit\s+ip\s+any\s+any\b", re.I),
        "Overly permissive `permit ip any any` detected; requires explicit security exception.",
    ),
)

_FALLBACK_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(\b(?:pre-shared-key\s+key|phash)\s+)(\S+)", re.I),
        r"\1<REDACTED_PAN_SECRET>",
    ),
    (
        re.compile(
            r"(\bset\s+(?:password|secret|psksecret)\s+(?:ENC\s+)?)(\S+)",
            re.I,
        ),
        r"\1<REDACTED_FORTI_SECRET>",
    ),
    (
        re.compile(
            r"(\b(?:password|shared-key|community\s+(?:read|write))\s+"
            r"(?:irreversible-cipher|cipher|simple)\s+)(\S+)",
            re.I,
        ),
        r"\1<REDACTED_HUAWEI_SECRET>",
    ),
    (
        re.compile(
            r'(\b(?:pre-shared-key\s+(?:ascii-text|hexadecimal)|encrypted-password)\s+)("[^"]+"|\S+)',
            re.I,
        ),
        r'\1"<REDACTED_JUNOS_SECRET>"',
    ),
    (
        re.compile(
            r"(\b(?:enable\s+(?:secret|password)|snmp-server\s+community|key-string"
            r"|neighbor\s+\S+\s+password|shared-secret|bind-pw|secret)\s+(?:[0-9]+\s+)?)(\S+)",
            re.I,
        ),
        r"\1<REDACTED_SECRET>",
    ),
)


def sanitize_for_llm(raw_text: str) -> tuple[str, int]:
    """Ensure zero raw device credentials ever enter LLM context or MCP outputs.

    Uses `zero_leak_netaudit` when installed, with a built-in deterministic fallback
    so security guarantees hold even in standalone installations.
    """
    try:
        from zero_leak_netaudit import (  # type: ignore[import-not-found]
            SanitizeOptions,
            sanitize_network_config,
        )

        res = sanitize_network_config(
            raw_text,
            SanitizeOptions(mask_secrets=True, mask_ips=False, mask_hostnames=False),
        )
        return str(res.sanitized), int(res.stats.secrets_redacted)
    except ImportError:
        pass

    text = raw_text
    count = 0
    for pattern, repl in _FALLBACK_SECRET_PATTERNS:
        text, n = pattern.subn(repl, text)
        count += n
    return text, count


def evaluate_command_policy(
    proposed_commands: list[str],
    rollback_commands: list[str],
) -> PolicyCheckResult:
    """Deterministically gate proposed CLI commands before CAB submission."""
    violations: list[PolicyViolation] = []
    warnings: list[str] = []

    if not any(cmd.strip() for cmd in proposed_commands):
        violations.append(
            PolicyViolation(
                command="",
                rule_id="POL-000",
                reason="Change proposal must include at least one non-empty configuration command.",
            )
        )

    if not any(cmd.strip() for cmd in rollback_commands):
        violations.append(
            PolicyViolation(
                command="",
                rule_id="POL-007",
                reason="CAB governance requires an explicit rollback command sequence.",
            )
        )

    for raw_cmd in proposed_commands:
        cmd = raw_cmd.strip()
        if not cmd:
            continue
        for rule_id, pattern, reason in _BLOCKED_COMMAND_RULES:
            if pattern.search(cmd):
                violations.append(PolicyViolation(command=cmd, rule_id=rule_id, reason=reason))
        for warn_re, warn_msg in _WARNING_PATTERNS:
            if warn_re.search(cmd):
                warnings.append(f"{cmd}: {warn_msg}")

    return PolicyCheckResult(
        allowed=len(violations) == 0,
        violations=violations,
        warnings=warnings,
    )
