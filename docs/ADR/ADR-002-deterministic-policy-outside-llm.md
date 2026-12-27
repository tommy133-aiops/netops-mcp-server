# ADR-002: Deterministic Policy Guardrails Outside LLM Prompt Instructions

- **Status**: Accepted
- **Date**: 2026-12-27

## Context

Prompt instructions alone ("please do not run destructive commands") are vulnerable to prompt injection, context drift, and model variability.

## Decision

All destructive CLI blocking (`POL-001`..`POL-007`), Pre-LLM credential redaction (`sanitize_for_llm` — integrating `zero-leak-netaudit` when present with a built-in deterministic fallback), and cutover drift classification execute in pure, unit-tested Python code outside the LLM reasoning loop.

## Consequences

- Security invariants are verified by deterministic `pytest` negative tests in CI on every commit rather than hoping an LLM obeys a system prompt.
