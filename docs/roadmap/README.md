# scainer Roadmap — From `0.0.1-dev` to State-of-the-Art AI Agent DLP

> **Vision:** One sensitive-data policy, enforced across every AI coding agent — from a lightweight open-source CLI on a developer's laptop to an unbypassable Enterprise Fleet Governance platform.

## Operating Model & Strategic Bets

| Dimension | Decision |
|---|---|
| **Team** | Solo founder + AI pair-programmer (lean Go-first stack, low-ops, fast wedge) |
| **Business Model** | Open-Core (MIT/Apache CLI & local engine; paid Enterprise Control Plane, fleet MDM, SIEM, SSO, anti-bypass) |
| **Deployment** | Metadata-only Cloud SaaS first (zero raw code/secrets leave the laptop); single-container Docker/Helm self-hosted later |
| **Initial Scope** | Nail **Claude Code + Cursor + Codex + MCP Proxy** first; expand to Copilot, Windsurf, Gemini CLI, and others in Phase 5 |
| **Primary Wedge** | 7-day `dry-run` **Shadow Risk Audit** (`scainer report`) that proves secret/path leakage before enforcement |

---

## Roadmap Overview

```mermaid
flowchart LR
    P0["Phase 0: Foundation & OSS v0.1"] --> P1["Phase 1: SOTA Core Engine & Gateway"]
    P1 --> P2["Phase 2: Multi-Agent + MCP Proxy Wedge"]
    P2 --> P3["Phase 3: Enterprise Control Plane MVP"]
    P3 --> P4["Phase 4: MDM, Anti-Bypass & Security Sign-Off"]
    P4 --> P5["Phase 5: Self-Hosted VPC & Ecosystem Scale"]
```

| Phase | Document | Status | Primary Objective | Key Deliverable | Target Outcome |
|---|---|---|---|---|---|
| **Phase 0** | [Phase 0: Foundation & OSS Readiness](phase-0-foundation.md) | In Progress | Close lab gaps, harden repo, ship OSS `v0.1.0` | CI/CD, GoReleaser, Homebrew/Scoop, lab closure | Trustworthy, installable OSS CLI |
| **Phase 1** | [Phase 1: SOTA Core Engine & Gateway](phase-1-core-engine.md) | Complete | Production-grade parsing, redaction & detection | Per-API parsers, SSE scanning, Vault, Gitleaks rules, fuzz/bench | Low-FP, low-latency core engine |
| **Phase 2** | [Phase 2: Multi-Agent + MCP Proxy Wedge](phase-2-agents-and-mcp.md) | Engineering Complete | Beat pure HTTP proxies & power pilot sales | `scainer mcp-proxy`, `scainer report`, `scainer doctor` | Organic OSS adoption + 5–10 design partners |
| **Phase 3** | [Phase 3: Enterprise Control Plane MVP](phase-3-enterprise-control-plane.md) | Not Started | Launch paid Metadata-Only Cloud SaaS | `scainer daemon`, web UI, SSO/SCIM, SIEM, billing | First paying annual enterprise contracts |
| **Phase 4** | [Phase 4: MDM, Anti-Bypass & Security](phase-4-mdm-antibypass-security.md) | Not Started | Pass Fortune 500 / regulated InfoSec reviews | Signed `.pkg`/`.msi`, Jamf/Intune, transparent proxy, SOC 2 | Unblocked enterprise procurement |
| **Phase 5** | [Phase 5: Scale, Self-Hosted & Expansion](phase-5-scale-and-expansion.md) | Not Started | Unlock air-gapped deals & expand TAM | Helm/Docker BYOC, local SLM classifier, Copilot/Windsurf | \$1M–\$5M+ ARR trajectory |

---

## Cross-Cutting Strategy & Reference Docs

- **Business, Pricing & GTM:** [Go-To-Market & Business Plan](gtm-and-business.md)
- **Threat Model & Tech Stack:** [Security & Architecture](security-and-architecture.md)
- **Existing Repo Documentation:**
  - [Project README](../../README.md)
  - [Lab Test Plan](../test-plan.md)
  - [Lab Test Results](../test-results.md)
  - [Codex & Cursor Spike](../spikes/codex-cursor.md)

---

## North-Star Metrics

| Category | Metric | Target |
|---|---|---|
| **Technical SLO** | Hook decision latency (p95) | `< 15 ms` |
| **Technical SLO** | Gateway inspection overhead (p95) | `< 25 ms` |
| **Detection Quality** | False-positive rate on benchmark corpus | `< 1%` |
| **OSS Adoption** | GitHub stars / weekly active CLI installs | `1,000+` stars / `500+` WAU by end of Phase 2 |
| **Commercial** | Design partners (Phase 2) -> Paying customers (Phase 3–4) | `5–10` pilots -> `10+` paid orgs (`$150k+` ARR) |
| **Scale** | Enterprise expansion (Phase 5) | `30–100+` orgs (`$1M–$5M` ARR) |

---

## How to Import into Notion

1. In Notion, open **Settings & Members -> Import -> Markdown & CSV** (or drag and drop the `docs/roadmap/` folder onto a parent Notion page).
2. Import `README.md` as the top-level hub page, then nest `phase-0-foundation.md` through `phase-5-scale-and-expansion.md`, `gtm-and-business.md`, and `security-and-architecture.md` as sub-pages.
3. Convert the Master Phase Table into a **Notion Database** if you want Kanban/Timeline views by `Status` and `Phase`.
