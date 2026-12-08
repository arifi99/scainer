# Phase 1: State-of-the-Art Core Engine & Gateway

| Field | Value |
|---|---|
| **Status** | Complete |
| **Owner** | Solo Founder + AI Pair-Programmer |
| **Target Horizon** | Months 1–3 |
| **Primary Goal** | Upgrade `internal/detect`, `internal/engine`, and `internal/gateway` from early scaffold to production-grade accuracy, structured parsing, and low-latency reliability |
| **Key Metric** | `< 1%` false-positive rate on benchmark corpus; `< 15 ms` hook p95; `< 25 ms` gateway overhead p95 |
| **Depends On** | [Phase 0: Foundation & OSS v0.1](phase-0-foundation.md) |

> **Why this matters:** Right now, [gateway.go](../../internal/gateway/gateway.go) scans raw HTTP request bodies. Escaped JSON strings can evade regexes, and naive redaction can break JSON payloads. Fixing this is table stakes before any security team trusts `scainer` in `enforce` mode.

---

## 1. Structured Per-API Gateway Parsing

Replace raw-body scanning in `internal/gateway` with schema-aware request & response parsers:

- [x] **Anthropic Messages Parser (`/v1/messages`):** Extract and scan `system`, `messages[].content` (text blocks, `tool_use` inputs, `tool_result` outputs), and metadata without touching JSON structure.
- [x] **OpenAI Chat Completions Parser (`/v1/chat/completions`):** Extract and scan `messages[].content`, `tool_calls[].function.arguments`, and `tool` role responses (including nested JSON-encoded tool arguments).
- [x] **OpenAI Responses Parser (`/v1/responses`):** Parse `input` items, instructions, and function call outputs.
- [x] **Compression Support (Fail-Closed on Unknown):** Decompress `gzip` and `deflate` request bodies before scanning (stripping `Content-Encoding` cleanly upstream), while rejecting unknown encodings (`br`, `zstd`, etc.) fail-closed (`415`). *(Note: `zstd` support deferred until external dependency is added.)*
- [x] **Body Size & Memory Guardrails:** Enforce configurable max payload limits (`maxBodyBytes = 10 MiB`) on both wire and decompressed payloads (zip-bomb protection).

---

## 2. Streaming SSE & WebSocket Transport

- [x] **Response-Side SSE Scanning:** Implement a chunk-window overlap buffer for Server-Sent Events (`text/event-stream`) so secrets split across two SSE `data:` chunks are still caught and redacted/terminated (plus non-streaming JSON response scanning).
- [x] **Codex WebSocket Support:** Reject WebSocket upgrades fail-closed (`501`) with audit logging so clients like Codex fall back to scanned HTTPS/SSE instead of tunneling unscanned frames.
- [x] **Structured Error Responses:** Return provider-native JSON error payloads (Anthropic `error` / OpenAI `error` formats) on `403` blocks so coding agents display clean, actionable messages instead of crashing.

---

## 3. Reversible & Format-Preserving Redaction

Generic `[REDACTED]` strings break code syntax and confuse LLMs during debugging.

- [x] **Deterministic Session Placeholder Vault:** Replace matched secrets with syntactically valid, deterministic placeholders (e.g., `SCAINER_REDACT_CLIENT_001`) scoped to a session/request in memory only (never persisted to disk).
- [x] **Optional Response Re-Hydration:** Support restoring placeholders in JSON and streaming SSE responses when `redaction.restore_in_response: true`.
- [x] **JSON-Safe Re-Serialization:** Re-serialize modified message fields through the structured parser so redaction never produces malformed JSON.

---

## 4. High-Signal Secret, PII & Custom Detection

Upgrade `internal/detect` beyond basic regex/keywords:

- [x] **Embed Gitleaks Rule Set:** Bundle curated Gitleaks secret patterns (AWS, GCP, Azure, GitHub, GitLab, npm, PyPI, Stripe, Slack, Twilio, SendGrid, Vault, HuggingFace, Anthropic/OpenAI keys, private keys, JWTs, DB connection strings).
- [x] **Shannon Entropy + Prefix/Checksum Validators:** Combine regex matches with entropy thresholds and structural validators (Luhn check for payment cards, Mod-97 for IBANs, SSA rules for SSNs) to eliminate noisy false positives.
- [x] **Local PII Detectors:** Add optional `builtin_pii` rules for SSNs, IBANs, phone numbers, email addresses, and credit cards.
- [x] **Allowlists & Scoped Suppressions:**
  - Global & per-rule `allowlist` (stopwords and regexes).
  - Inline comment suppressions (`scainer:ignore`) for intentional test fixtures (controllable via `allow_inline_ignore: false`).
- [x] **Rule Severity & Tagging:** Support `severity` (`low | medium | high | critical`), `tags`, and `min_entropy` in `policy.yaml`.

---

## 5. Benchmark Corpus, Fuzzing & Performance SLOs

- [x] **Labeled FP/FN Benchmark Suite (`internal/engine/corpus_test.go`):** `TestCorpusAccuracy` verifies `0` false negatives across 22 positive secret/PII cases and `0%` false positives across 16 benign code/UUID/SHA/stopword/invalid-checksum cases.
- [x] **Go Fuzzing (`internal/gateway/fuzz_test.go`):** Native `testing.F` fuzzers for `FuzzScanJSON` (251k execs), `FuzzSSEScanReader` (240k execs), and `FuzzDecodeBody` (43k execs) with zero panics or JSON/size invariant violations.
- [x] **Latency Benchmarks (`make bench`):** Measured on Windows amd64 (Ryzen 7 9800X3D):
  - 12 KB engine scan: `2.40–3.32 ms/op` (SLO `< 15 ms`)
  - 15 KB structured Anthropic JSON gateway scan: `2.70–2.78 ms/op` (SLO `< 25 ms`)
  - 50-chunk SSE stream scan: `4.82 ms/op` total

---

## Exit Criteria

- [x] Gateway parses Anthropic Messages, OpenAI Chat, and OpenAI Responses natively (zero raw-body regex hacks).
- [x] Streaming SSE response scanning passes split-chunk tests.
- [x] Reversible placeholder redaction preserves valid JSON and code syntax.
- [x] Gitleaks rule set + entropy + allowlists achieve `< 1%` FP rate on the benchmark corpus (`0%` measured).
- [x] Hook p95 `< 15 ms` and gateway overhead p95 `< 25 ms` verified by benchmarks.

---

**Next:** [Phase 2: Multi-Agent Hardening & MCP Proxy Wedge](phase-2-agents-and-mcp.md)
