# Security, Threat Model & Technical Architecture

> **Guiding Principle:** Never claim security guarantees you haven't verified in the lab. Document every layer's exact trust boundary and compensate for agent-specific gaps transparently.

---

## 1. Layer-by-Layer Threat Model & Trust Boundaries

Building directly on the findings in [test-results.md](../test-results.md):

| Layer | What It Enforces | Known Limits / Gaps | How Later Phases Compensate |
|---|---|---|---|
| **Agent Hooks** (`hook claude/cursor/codex`) | Pre-prompt, pre-file-read, pre-Tab-read, pre-shell, pre-MCP, pre-tool-write | Cannot rewrite prompts (`redact` acts as `block`); Cursor has no shell-output hook (U10) | Pair with **MCP Proxy**, **Gateway**, and **Sandboxing** |
| **LLM Gateway** (`serve`) | Request & response scanning for Anthropic/OpenAI APIs | Only sees traffic routed via `BASE_URL`; Cursor backend sees prompts before gateway | **Phase 1** per-API parsing + **Phase 4** transparent proxy / SWG |
| **MCP Proxy** (`mcp-proxy`) | Bidirectional inspection of MCP tool inputs & outputs | Only covers MCP servers routed through `scainer` | **Phase 2** `scainer gen` auto-wrapping + **Phase 4** MDM lock-down |
| **Self-Protection** (`self_protection`) | Blocks shell/tool calls touching guardrail files | Determined local admin can still edit unmanaged files by hand (U9b) | **Phase 4** root-owned MDM paths + tamper alerts |
| **MDM & Network** (Phase 4) | Root-owned configs, system TLS/PAC proxy, heartbeat alerts | Requires MDM enrollment & corporate network/endpoint agent | Enterprise standard for managed fleets |

---

## 2. Zero-Secret-Egress Architectural Invariants

This invariant is `scainer`'s strongest security selling point during enterprise InfoSec reviews:

1. **No Raw Values in Audit Logs:** `audit.Event` ([audit.go](../../internal/audit/audit.go)) records `time`, `surface`, `agent`, `path`, `action`, `enforced`, `outcome`, `rule_ids`, and `matches` count — **never** matched substrings, prompt text, or file contents.
2. **In-Memory Redaction Vault Only:** Reversible redaction placeholders (Phase 1) live strictly in ephemeral process memory for the active session/request and are never written to disk or telemetry.
3. **Metadata-Only SaaS Sync:** `scainer daemon` (Phase 3) sends only `audit.Event` metadata, hashed machine/repo IDs (optional), and policy version hashes to the Cloud Control Plane.
4. **Fail-Closed by Default on Unscannable Payloads:** Unknown `Content-Encoding` or oversized bodies fail closed (`415` / `413`), and generated Cursor hooks default to `failClosed: true`.

---

## 3. Fail-Closed vs. Fail-Open Policy Matrix

| Surface | Default Mode | Configurable Override? | Rationale |
|---|---|---|---|
| **LLM Gateway** (`serve`) | Fail-Closed | Optional fail-open for non-prod | Prevents unscanned/compressed payloads from bypassing DLP |
| **Prompt & Tool Hooks** (`PreToolUse`, `beforeSubmitPrompt`) | Fail-Closed | Yes (per policy) | Broken hook binary must not silently leak secrets |
| **Cursor Tab Hook** (`beforeTabFileRead`) | Fail-Closed (`< 15 ms` SLO) | Yes (can switch to `warn`/async) | Latency-sensitive; teams may prefer fail-open if latency spikes |
| **MCP Proxy** (`mcp-proxy`) | Fail-Closed | Yes | Prevents uninspected DB/SaaS tool exfiltration |
| **SaaS Control Plane Unreachable** | **Fail-Safe Offline** | N/A | Daemon enforces last signed cached policy bundle locally and buffers audit logs |

---

## 4. Solo-Founder Tech Stack Recommendations

Optimize for **low operational overhead, single-binary simplicity, and fast iteration**:

| Component | Recommended Stack | Why |
|---|---|---|
| **CLI, Engine, Gateway, MCP Proxy, Daemon** | **Go** (existing) | Single static binary, cross-compiles cleanly, low memory, fast startup (`< 15 ms` hooks) |
| **Control Plane API** | **Go** (`net/http` / `chi` or `echo`, `sqlc`) | Shares types/policy validation directly with the CLI |
| **Database** | **PostgreSQL** (managed RDS / Neon / Supabase) | Battle-tested multi-tenancy, JSONB for policy versions, partitioned audit tables |
| **Web UI** | **TypeScript + React (Vite)** or **Go + HTMX/Tailwind** | Fast to build with AI pair-programming; minimal runtime ops |
| **SSO / SCIM** | **WorkOS** (early) or **Dex / custom SAML+OIDC** | Avoids weeks of brittle enterprise SAML edge cases as a solo founder |
| **Billing** | **Stripe** | Standard subscriptions, seat metering, and enterprise invoicing |
| **Hosting (SaaS MVP)** | **Fly.io** or **AWS ECS Fargate** + **Cloudflare** | Zero Kubernetes tax until Phase 5 self-hosted Helm chart |

---

## 5. Performance & Reliability SLOs

- **Hook Cold-Start + Scan Latency:** `p50 < 8 ms`, `p95 < 15 ms`, `p99 < 30 ms` (critical for Cursor Tab).
- **Gateway Added Overhead:** `p95 < 25 ms` per request (excluding upstream LLM time-to-first-token).
- **Daemon Memory Footprint:** `< 50 MB` RSS idle on developer laptops.
- **Offline Resilience:** `100%` local enforcement continuity when disconnected from the SaaS Control Plane; bounded disk ring buffer (e.g., `50 MB` max) for queued metadata events.
