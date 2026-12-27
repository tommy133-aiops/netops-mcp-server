# Security Policy

## Guardrail Guarantees

- `netops-mcp-server` is strictly **Read-Only First** and contains **zero** live device write execution code in its MCP tool handlers.
- All diagnostic evidence is passed through deterministic Pre-LLM secret redaction before leaving the server boundary.
- Destructive multi-vendor commands (`POL-001`..`POL-007`) are hard-blocked deterministically in Python code.

## Reporting a Vulnerability or Guardrail Bypass

If you identify a policy-gate bypass, secret-redaction miss, or concurrency bug:

1. **Do not** submit real network configs or credentials in a public issue.
2. Email a synthetic minimal reproduction to `hi@tommy133.org`.
