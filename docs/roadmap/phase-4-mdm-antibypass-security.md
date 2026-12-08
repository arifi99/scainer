# Phase 4: MDM, Anti-Bypass & Security Sign-Off

| Field | Value |
|---|---|
| **Status** | Not Started |
| **Owner** | Solo Founder + External Security Auditor (pentest/SOC 2) |
| **Target Horizon** | Months 7–10 |
| **Primary Goal** | Pass Fortune 500 / regulated enterprise InfoSec reviews by closing local bypass vectors, shipping MDM installers, and achieving third-party security validation |
| **Key Metric** | Zero-blocker InfoSec procurement sign-off; SOC 2 Type I/II complete |
| **Depends On** | [Phase 3: Enterprise Control Plane MVP](phase-3-enterprise-control-plane.md) |

> **Reality Check:** In Phase 0–3, a determined developer with local admin rights can edit `~/.cursor/hooks.json` or unset `ANTHROPIC_BASE_URL`. Phase 4 closes those gaps for enterprise security teams.

---

## 1. Signed Installers & MDM Fleet Deployment

- [ ] **Notarized macOS `.pkg` Installer:** Signed with Apple Developer ID + notarized; installs `scainer` binary, LaunchDaemon, and enrollment plist cleanly.
- [ ] **Signed Windows `.msi` Installer:** Signed with EV/Authenticode certificate; installs `scainer` binary and Windows Service.
- [ ] **Ready-to-Import MDM Profiles:** Publish tested templates & documentation for:
  - **Jamf Pro** & **Kandji** (macOS)
  - **Microsoft Intune** (Windows + macOS)
- [ ] **Enterprise-Managed Hook & Policy Paths:** Deploy agent configs/hooks into root/admin-owned system paths (where supported by Claude Code / Cursor / Codex) so standard users cannot modify or delete them.

---

## 2. Anti-Bypass Network & Endpoint Layer

Catch agents, CLI tools, or custom Python/curl scripts that ignore `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`:

- [ ] **System-Level Transparent Proxy / PAC Option:** Optional local proxy mode (using OS proxy settings / PAC or local loopback CA for `api.anthropic.com`, `api.openai.com`, etc.) managed via MDM.
- [ ] **SWG / SASE Integration Guides & Connectors:** Document and test deploying `scainer` gateway as an upstream/ICAP/webhook or sidecar with **Zscaler**, **Netskope**, and **Cloudflare Gateway** so network-level LLM traffic is governed even if local hooks are skipped.
- [ ] **Cursor Backend / Unroutable Traffic Visibility:** Explicitly document and detect unroutable agent traffic patterns in fleet telemetry so admins know which surfaces rely on hooks vs. network proxy.

---

## 3. Tamper Detection & Fleet Health Monitoring

- [ ] **Continuous Integrity Checks:** `scainer daemon` periodically hashes managed hook files, `settings.json`, `hooks.json`, and `config.toml` and verifies they match the active policy bundle.
- [ ] **Tamper Alerts:** Emit a `critical` metadata event (and optional Slack/SIEM alert) if a hook file is deleted, modified, or shadowed, or if `scainer` is killed.
- [ ] **Missed-Heartbeat Alerts:** Flag devices that stop checking in while active on corporate SSO/MDM.

---

## 4. Third-Party Security Audit & Compliance Readiness

- [ ] **External Penetration Test & Code Audit:** Hire a reputable security firm to pentest the SaaS Control Plane, `scainer daemon` (local privilege escalation / symlink / TOCTOU checks), and `scainer` gateway.
- [ ] **SOC 2 Type I -> Type II:** Automate evidence collection via Vanta or Drata; complete Type I first (fast), then Type II observation window.
- [ ] **Public Trust Center:** Publish architecture whitepaper, zero-secret-egress attestation, pentest summary letter, subprocessor list, and uptime SLA.
- [ ] **Standard Legal Templates:** Finalize enterprise DPA (Data Processing Addendum), MSA, and HIPAA BAA (since SaaS is metadata-only, BAA scope is minimal).

---

## Exit Criteria

- [ ] Signed `.pkg` and `.msi` packages deploy cleanly via Jamf, Kandji, and Intune with zero manual terminal steps.
- [ ] Tamper detection triggers real-time SIEM/Slack alerts when managed hooks are altered.
- [ ] Third-party pentest completed with all critical/high findings remediated.
- [ ] SOC 2 Type I report and Trust Center live for enterprise procurement.

---

**Next:** [Phase 5: Self-Hosted VPC, Semantic AI & Ecosystem Scale](phase-5-scale-and-expansion.md)
