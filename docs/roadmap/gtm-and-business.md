# Go-To-Market, Pricing & Business Plan

> **Core Positioning:** Don't sell `scainer` as *"a tool that slows developers down."* Sell it as **"the guardrail that lets your security team unblock Claude Code, Cursor, and Codex safely."**

---

## 1. Open-Core Feature Boundary

A strict, transparent boundary prevents the free tier from cannibalizing enterprise revenue while maximizing developer adoption.

| Capability | Free / Open-Source (CLI) | Team / Pro (Cloud SaaS) | Enterprise (Cloud SaaS) | Enterprise Self-Hosted |
|---|---|---|---|---|
| Local `policy.yaml` + `check` / `serve` / `hook` / `gen` | Included | Included | Included | Included |
| Gitleaks rules, entropy, PII, reversible redaction | Included | Included | Included | Included |
| `scainer mcp-proxy`, `init`, `doctor`, `report` | Included | Included | Included | Included |
| Local JSONL metadata audit logs | Included | Included | Included | Included |
| Central Web UI & Fleet Policy Sync (`scainer daemon`) | — | Included | Included | Included |
| Staged Rollouts (`dry-run` -> `enforce` rings) | — | Included | Included | Included |
| Role-Based Access Control (RBAC) & Audit Explorer | — | Basic | Full | Full |
| SAML/OIDC SSO & SCIM Group Sync | — | — | Included | Included |
| SIEM Streaming (Splunk, Datadog, Sentinel, S3) | — | — | Included | Included |
| Signed MDM Installers (`.pkg`/`.msi`) + Tamper Alerts | — | — | Included | Included |
| Anti-Bypass Network Proxy & SWG Connectors | — | — | Included | Included |
| Compliance Packs (SOC 2, HIPAA, PCI, EU AI Act) | — | — | Included | Included |
| Single-Container / Helm BYOC & Air-Gapped License | — | — | — | Included |

---

## 2. Ideal Customer Profile (ICP) & Personas

- **Target Companies:** `100–5,000+` engineers in regulated or IP-sensitive industries (**fintech, healthcare/biotech, defense/govtech, enterprise B2B SaaS**) that are actively adopting or evaluating Claude Code, Cursor, and Codex.
- **Economic Buyer:** **CISO**, **VP of Security**, or **VP of Engineering** (who owns the budget to unblock AI productivity without failing SOC 2 / customer security questionnaires).
- **Internal Champion:** **Staff Security Engineer / Head of AppSec / DevEx Platform Lead** (discovers `scainer` via GitHub/HN, runs the 7-day `dry-run` pilot, and presents the report to the CISO).

---

## 3. Pricing, Packaging & Revenue Math

| Tier | Target Price | Billing Model |
|---|---|---|
| **Open-Source** | `$0` | Free forever (Apache 2.0 / MIT) |
| **Team / Pro** | `$12 / active dev / month` | Self-serve monthly/annual card (min 5 seats) |
| **Enterprise** | `$25–$35 / active dev / month` | Annual contract / invoice (min 50 seats) |
| **Enterprise Self-Hosted** | `Enterprise + 25–40%` (or `$50k+/yr` floor) | Annual license key for VPC / air-gapped |

### ARR Milestones
- **\$0 -> \$100k ARR:** `4–6` Enterprise design-partner conversions (e.g., 100 devs × \$25/mo = \$30k/yr each).
- **\$100k -> \$1M ARR:** `20–30` mid-market customers (avg. 150 devs × \$25/mo = \$45k ACV).
- **\$1M -> \$5M ARR:** `50–80` customers including 500–2,000-seat enterprise & self-hosted deals (\$150k–\$400k ACV).

---

## 4. Go-To-Market Playbook

### A. Open-Source Launch & Developer Distribution (Phase 0–2)
- [x] **Landing Page (`site/`):** Built Hallmark Cobalt static landing page ready for Vercel / GitHub Pages deployment.
- [ ] **GitHub & Launch Posts:** Publish a crisp "Show HN", `r/netsec`, `r/devops`, and `r/ClaudeAI` / Cursor community post with a 60-second demo GIF showing `scainer` catching a `.env` read + MCP DB secret leak.
- [ ] **High-Intent Technical Content:** Write 3–5 deep-dive blog posts backed by real lab data (e.g., *"Why LLM HTTP Proxies Miss Cursor Tab and MCP Leaks — And How to Fix It"*).
- [ ] **Security Newsletter & Podcast Outreach:** Pitch `tl;dr sec`, `CloudSecList`, and AppSec communities.

### B. The "7-Day Shadow Risk Audit" Sales Wedge (Phase 2–3)
- [ ] **Step 1 (15-min setup):** Champion runs `scainer init` in `dry-run` mode across 10–20 volunteer developers. Zero workflow disruption.
- [ ] **Step 2 (7 days):** Developers code normally with Claude Code, Cursor, Codex, and MCP servers.
- [ ] **Step 3 (Day 8 readout):** Run `scainer report` to generate an executive PDF/HTML summary: *"14 AWS keys, 3 `.env` files, and 22 internal hostnames flagged in 7 days — 0 blocked yet."*
- [ ] **Step 4 (Close):** Security team uses that concrete evidence to justify an annual Enterprise pilot to roll out `enforce` mode fleet-wide via MDM.

### C. Design Partner Checklist (Target: 5–10 Orgs)
- [ ] Identify 10 target CISOs / Heads of AppSec via warm intros, LinkedIn, and OSS GitHub stargazers.
- [ ] Offer free 60-day Enterprise beta + direct Slack channel in exchange for weekly feedback and an anonymized case study / quote upon success.
- [ ] Track pilot conversion blockers systematically to prioritize Phase 3/4 features.

---

## 5. Legal, Finance & Operations Checklist

- [ ] **Company Formation:** Incorporate (e.g., Delaware C-Corp or local equivalent) + separate business bank account & accounting before signing paid pilots.
- [ ] **OSS Contributor License (DCO / CLA):** Ensure clean IP ownership for Open-Core commercial licensing.
- [ ] **Enterprise Contracts:** Prepare standard **MSA**, **SLA** (99.9% Control Plane uptime), **DPA** (GDPR), and **BAA** (HIPAA — simplified by metadata-only design).
- [ ] **Insurance:** Obtain Commercial General Liability + **Tech E&O / Cyber Insurance** (required by most enterprise procurement teams above \$25k ACV).
- [ ] **Support Tiers:** Define response SLAs (Community: best-effort GitHub; Pro: 1 business day email; Enterprise: 4-hour Slack/ticket SLA).
