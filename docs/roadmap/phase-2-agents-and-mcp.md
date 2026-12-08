# Phase 2: Multi-Agent Hardening & MCP Proxy Wedge

| Field | Value |
|---|---|
| **Status** | Engineering Complete (awaiting design-partner pilots) |
| **Owner** | Solo Founder + AI Pair-Programmer |
| **Target Horizon** | Months 2–4 (overlaps end of Phase 1) |
| **Primary Goal** | Build the differentiated multi-agent + MCP developer wedge that beats pure HTTP proxies and powers the free-to-paid "Shadow Risk Audit" sales motion |
| **Key Metric** | `1,000+` GitHub stars / `500+` WAU + `5–10` enterprise design-partner pilots |
| **Depends On** | [Phase 1: SOTA Core Engine & Gateway](phase-1-core-engine.md) |

> **Strategic Insight:** Pure LLM HTTP proxies cannot govern MCP servers or local agent tool calls. An all-in-one Go binary covering **LLM Gateway + Native Hooks + MCP Proxy + 7-Day Risk Report** is a category-defining wedge.

---

## 1. MCP Proxy (`scainer mcp-proxy`)

Model Context Protocol (MCP) servers give coding agents direct access to databases, Jira, Slack, GitHub, and internal APIs — creating a massive bidirectional leak vector.

- [x] **Stdio MCP Proxy (`scainer mcp-proxy -- CMD`):** Wrap any local MCP server command and inspect JSON-RPC `tools/call` requests and `tools/call` responses.
- [x] **SSE / Streamable-HTTP MCP Proxy (`scainer mcp-proxy -upstream URL`):** Support remote MCP servers over HTTP/SSE.
- [x] **MCP Server Allowlist / Denylist:** Added `mcp.allowed_servers`, `mcp.blocked_servers`, and `mcp.blocked_tools` (exact, `server:tool`, and glob) to `policy.yaml`.
- [x] **Bidirectional Redaction & Blocking:**
  - Block (`-32001`) or redact secrets/PII/self-protection violations in tool inputs before they hit external MCP servers.
  - Block (`-32002`) or redact secrets/PII in tool outputs *before* they enter the LLM context window.
- [x] **Config Generation Support:** Added `scainer gen mcp -in FILE [-write]` (`mcpproxy.WrapMCPConfig`) to wrap existing stdio MCP entries in `.cursor/mcp.json` and Claude Code `.mcp.json` configs idempotently.

---

## 2. Developer Experience & Hardened Adapters

- [x] **`scainer init` (Interactive Onboarding):** Auto-detect installed agents (Claude Code, Cursor, Codex), generate a starter `policy.yaml` in `dry-run` mode, and wire hooks safely with `.bak` backup of existing configs.
- [x] **`scainer doctor` (Self-Diagnostics):** Single command (`-json` supported) that verifies:
  - `policy.yaml` validity & security posture
  - Installed agent hooks and `failClosed: true` settings
  - Gateway reachability (`/healthz`)
  - Audit log directory writability
- [x] **Productionize Adapters:**
  - **Claude Code:** Full support for `UserPromptSubmit`, `PreToolUse`, managed settings, and deny rules.
  - **Cursor:** Full support for `beforeSubmitPrompt`, `beforeReadFile`, `beforeTabFileRead`, `beforeShellExecution`, `beforeMCPExecution`, and `preToolUse`.
  - **Codex:** `config.toml` / `requirements.toml` generation and hook handling.

---

## 3. Executive "Shadow Risk Audit" Report (`scainer report`)

This is the primary **free-to-paid conversion engine** (see [GTM & Business Plan](gtm-and-business.md)).

- [x] **JSONL Aggregation Engine (`internal/report`):** Parse single or merged `scainer-audit.jsonl` files with `-days` window filtering and zero secret values.
- [x] **Output Formats:**
  - Terminal summary table (`-format text`)
  - GFM Markdown (`-format md`)
  - Self-contained print-to-PDF HTML report (`-format html`) and `-format json`
- [x] **Report Sections:**
  - Executive summary (`TotalEvents`, `Blocked`, `Redacted`, `WouldBlock`, `WouldRedact`)
  - Breakdown by **Agent** and **Surface**
  - Top triggered **Rules** and **Daily Trend**
  - Automated recommendations for `allowlist` tuning, `mode: enforce` readiness, tampering alerts, and MCP proxy usage

---

## 4. Agent Version-Drift CI Harness

Vendor schemas change frequently. Catch breakage before users do.

- [x] **Golden Payload Fixture Suite:** Stored sanitized hook payloads for Cursor (`internal/adapters/cursor/testdata/*.json`), Claude Code, and Codex (`internal/adapters/claudecode/testdata/*.json`) plus TOML/JSON schema contract tests (`contract_test.go`).
- [x] **Repeatable Vendor Release Checklist:** Documented a 15-minute lab smoke-test runbook in [vendor-release-checklist.md](../vendor-release-checklist.md).

---

## Exit Criteria

- [x] `scainer mcp-proxy` works cleanly with stdio and HTTP/SSE MCP servers (tested end-to-end in `internal/mcpproxy`).
- [x] `scainer init` and `scainer doctor` take a new user from zero to protected `dry-run` in `< 2 minutes`.
- [x] `scainer report` generates a CISO-ready HTML/Markdown risk report from `scainer-audit.jsonl`.
- [ ] 5–10 design-partner teams have run a 7-day `dry-run` pilot using `scainer`.

---

**Next:** [Phase 3: Enterprise Control Plane MVP](phase-3-enterprise-control-plane.md)
