# Phase 3: Enterprise Control Plane MVP (Metadata-Only Cloud SaaS)

| Field | Value |
|---|---|
| **Status** | Not Started |
| **Owner** | Solo Founder + AI Pair-Programmer |
| **Target Horizon** | Months 4–7 |
| **Primary Goal** | Launch the paid **Metadata-Only Cloud SaaS Control Plane** to convert design partners into paying annual contracts |
| **Key Metric** | First `5–10` paying organizations (`$100k–$150k+` ARR) |
| **Depends On** | [Phase 2: Multi-Agent + MCP Proxy Wedge](phase-2-agents-and-mcp.md) |

> **Core Invariant:** The Cloud SaaS Control Plane is **metadata-only**. Raw source code, prompts, file contents, and matched secret values **never** leave the developer's machine. Only rule IDs, counts, actions, agent names, timestamps, and hashed/machine-scoped identifiers are transmitted.

---

## 1. Open-Core Architecture & Repository Boundary

- [ ] **Clean OSS vs. Enterprise Split:** Keep the CLI, detectors, local engine, gateway, MCP proxy, and adapters in the Apache-2.0/MIT OSS repo; place the SaaS Control Plane, multi-tenant API, and enterprise fleet sync/UI in a separate private commercial repo.
- [ ] **Signed Policy Bundle Spec:** Define a versioned, cryptographically signed policy bundle format (`Ed25519`) so the OSS CLI/daemon verifies policy integrity before applying updates.

---

## 2. Fleet Daemon (`scainer daemon`)

A lightweight background service running on developer workstations (launchd on macOS, systemd on Linux, Windows Service):

- [ ] **Device Enrollment:** One-time enrollment token (issued via MDM or SSO login) exchanging for a short-lived/rotatable mTLS client certificate or signed device token.
- [ ] **Policy Sync & Inheritance:** Pull org -> team -> repo policy bundles on interval + ETag/webhook; cache locally in root/user-protected storage so enforcement continues **offline**.
- [ ] **Local Gateway Supervision:** Optionally manage the local `scainer serve` gateway lifecycle cleanly in the background.
- [ ] **Metadata-Only Telemetry Upload:** Batch and stream `audit.Event` records (plus sanitized device/agent version metadata) with exponential backoff and disk-backed ring buffer for offline resilience.

---

## 3. Multi-Tenant SaaS Control Plane & Web UI

Keep the stack lean for a solo founder (see [Security & Architecture](security-and-architecture.md)): **Go HTTP API + PostgreSQL + lightweight TypeScript/React or Go/HTMX UI**.

- [ ] **Tenant Isolation:** Strict `org_id` row-level/schema isolation in Postgres, encrypted secrets/tokens at rest, audit-logged admin actions.
- [ ] **Fleet Inventory:** Live view of enrolled machines, OS, `scainer` version, active agents (Claude Code/Cursor/Codex), and last heartbeat.
- [ ] **Central Policy Studio:**
  - Visual + YAML policy editor with schema validation
  - Policy versioning & rollback
  - **Staged Rollout Rings:** Roll out a new rule to `canary` (5% devs) in `dry-run` -> `org-wide dry-run` -> `enforce`
- [ ] **Audit Explorer & Risk Dashboards:** Search/filter events by user, team, agent, surface, rule ID, and outcome; CSV/JSON export.

---

## 4. Enterprise Identity, RBAC & Billing

- [ ] **SSO (SAML 2.0 & OIDC):** Support Okta, Microsoft Entra ID, and Google Workspace (via WorkOS or Dex/custom OIDC/SAML to save solo engineering time).
- [ ] **SCIM Directory Sync:** Auto-sync groups/teams from IdP for team-scoped policies.
- [ ] **RBAC:** Roles for `Owner`, `Security Admin` (edit policies), `Security Analyst` (read audit/dashboards), and `Auditor` (read-only compliance exports).
- [ ] **Billing & Metering:** Stripe integration for self-serve Team/Pro cards + annual invoice/PO support for Enterprise contracts based on active seats.

---

## 5. SIEM & Real-Time Alerting

- [ ] **SIEM Connectors:** Stream metadata-only audit events in near real-time to:
  - Splunk (HTTP Event Collector)
  - Datadog Logs
  - Microsoft Sentinel / Azure Log Analytics
  - AWS S3 (hourly JSONL/Parquet delivery for Snowflake/Athena)
- [ ] **Alerting Webhooks:** Slack, Microsoft Teams, and PagerDuty notifications on high-severity events (e.g., `block` on prod private key or `self_protection` tampering attempt).

---

## Exit Criteria

- [ ] `scainer daemon` enrolls, syncs signed policies, works offline, and streams metadata-only audit logs with zero secret egress.
- [ ] Multi-tenant SaaS UI supports SSO, RBAC, staged `dry-run -> enforce` rollouts, and SIEM streaming.
- [ ] At least 3–5 design partners have converted to paid annual contracts.

---

**Next:** [Phase 4: MDM, Anti-Bypass & Security Sign-Off](phase-4-mdm-antibypass-security.md)
