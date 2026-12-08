# Phase 5: Self-Hosted VPC, Semantic AI & Ecosystem Scale

| Field | Value |
|---|---|
| **Status** | Not Started |
| **Owner** | Solo Founder + Early Hires (Support/Enterprise Eng) |
| **Target Horizon** | Months 10–18 |
| **Primary Goal** | Unlock regulated/air-gapped enterprise deals and expand Total Addressable Market (TAM) across the entire AI coding ecosystem |
| **Key Metric** | `$1M–$5M+` ARR; air-gapped & multi-IDE coverage |
| **Depends On** | [Phase 4: MDM, Anti-Bypass & Security Sign-Off](phase-4-mdm-antibypass-security.md) |

---

## 1. Self-Hosted / BYOC & Air-Gapped Control Plane

Required for defense, banking, sovereign cloud, and strict healthcare buyers:

- [ ] **Single-Container / Helm Packaging:** Package the Control Plane API + Web UI + migrations into a hardened, distroless/minimal Docker image and official **Helm chart**.
- [ ] **Cloud Marketplace & IaC:** Publish Terraform modules for AWS (ECS/EKS + RDS), GCP (Cloud Run/GKE + Cloud SQL), and Azure, plus AWS/GCP Marketplace private offers.
- [ ] **Offline License Verification:** Signed offline license keys (seat count, expiration, enabled features) for air-gapped VPCs with zero external phone-home.

---

## 2. Context-Aware Semantic Detection (Near-Zero False Positives)

Regex and entropy catch structured secrets, but miss *unstructured proprietary IP* and still flag occasional test/example strings.

- [ ] **Local SLM / ONNX Classifier (Optional Sidecar):** Run a fast, quantized local model (e.g., small NER/classification model via ONNX Runtime) on-device to distinguish real credentials/PII from mock data and classify proprietary source code / architecture docs.
- [ ] **Configurable LLM-as-Judge (Async / High-Risk Escalation):** Optional policy action to escalate ambiguous `warn` payloads to an enterprise-approved private LLM endpoint (e.g., customer's own Azure OpenAI / Bedrock VPC endpoint) for context scoring.

---

## 3. Expanded AI Coding Agent Ecosystem

Expand beyond Claude Code, Cursor, and Codex:

- [ ] **GitHub Copilot** (IDE / CLI / enterprise proxy & extension telemetry integration)
- [ ] **Windsurf (Codeium)**
- [ ] **Google Gemini CLI / Antigravity / IDE integrations**
- [ ] **Cline / Roo Code / OpenCode**
- [ ] **JetBrains AI Assistant**
- [ ] **Generic CLI / Shell Wrapper (`scainer wrap -- <agent>`)** for emerging agents before native adapters exist.

---

## 4. Compliance Policy Packs & Evidence Automation

- [ ] **One-Click Policy Packs:** Pre-built, auditor-reviewed `policy.yaml` bundles for:
  - **SOC 2 / ISO 27001** (credentials, customer PII, prod DB access)
  - **HIPAA** (PHI detectors + strict MCP DB guardrails)
  - **PCI-DSS** (PAN/CVV/track data + Luhn validation)
  - **EU AI Act / GDPR** (EU PII + audit trail retention)
- [ ] **Continuous Compliance Integrations:** Push control-effectiveness evidence directly into **Vanta** and **Drata**; integrate risk posture signals with **CrowdStrike** / **Wiz**.

---

## Exit Criteria

- [ ] Self-hosted Helm/Docker Control Plane deploys in a customer VPC in `< 30 minutes` and passes air-gapped verification.
- [ ] Semantic classifier measurably reduces false positives on ambiguous secrets/PII while catching unstructured IP leaks.
- [ ] `6+` major AI coding agents supported with automated contract tests.
- [ ] Repeatable enterprise sales motion driving `$1M+` ARR.
