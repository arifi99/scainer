# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately by emailing **`baftiu99@gmail.com`** (or via GitHub Private Vulnerability Reporting once enabled on `arifi99/scainer`).

Please include:
- A clear description of the vulnerability and potential impact
- Steps to reproduce or a minimal proof-of-concept
- Affected `scainer` version (`scainer version`) and OS/agent environment

### Response Timeline

- **Acknowledgment:** Within **48 hours**
- **Triage & Initial Assessment:** Within **5 business days**
- **Fix & Coordinated Disclosure:** Target within **30 days** for critical/high issues

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` / `main` | Yes |
| `< 0.1.0` | No (early scaffold) |

## Security Scope & Threat Model

`scainer` enforces a **zero-secret-egress invariant** in its audit trail: `audit.Event` logs rule IDs, actions, and match counts only — matched secret values are never recorded.

For a full breakdown of what each enforcement layer (gateway, agent hooks, self-protection) can and cannot stop, see [docs/roadmap/security-and-architecture.md](docs/roadmap/security-and-architecture.md) and [README.md](README.md#known-limits-be-honest-with-users).
