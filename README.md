# scainer

One sensitive-data policy, enforced across AI coding agents.

Status: `v0.1.0`-ready OSS CLI (not yet third-party security-audited).

## How it works

```
policy.yaml ──► engine (detectors + vault) ──┬─► gateway    (Anthropic / OpenAI HTTP + SSE proxy)
                                             ├─► mcp-proxy  (stdio + HTTP/SSE MCP proxy)
                                             ├─► hooks      (Claude Code / Cursor / Codex)
                                             └─► generators (init, gen, doctor, report)
```

- **Policy ([policy.example.yaml](policy.example.yaml)):** One YAML file for rules, actions (`log | warn | redact | block`), `builtin_secrets`, `builtin_pii`, `redaction` (`static` or `placeholder` vault), `allowlist`, `mcp` server/tool governance, `blocked_paths`, `self_protection`, and `gateway.routes`.
- **Detection Engine:** 22 Gitleaks-grade secret detectors, Shannon entropy & checksum validators (Luhn, IBAN Mod-97, SSA SSN), opt-in local PII, global/per-rule allowlists, inline `scainer:ignore` suppressions, and an ephemeral in-memory `SCAINER_REDACT_<RULE>_001` placeholder vault.
- **LLM Gateway (`scainer serve`):** Reverse proxy with structured per-API JSON parsing for Anthropic Messages (`/v1/messages`), OpenAI Chat Completions (`/v1/chat/completions`), and OpenAI Responses (`/v1/responses`), `gzip`/`deflate` decompression with zip-bomb caps, streaming SSE chunk-window response scanning, optional placeholder re-hydration, and fail-closed WebSocket rejection.
- **MCP Proxy (`scainer mcp-proxy`):** Bidirectional DLP proxy for stdio (`-- CMD`) and remote HTTP/SSE (`-upstream URL`) MCP servers — enforces server allow/deny lists and tool denylists, scans `tools/call` inputs, outputs and error replies (including batches and gzip/deflate bodies; in `enforce` mode, HTTP messages it cannot decode are blocked), and wraps existing `.cursor/mcp.json` / `.mcp.json` configs via `scainer gen mcp`.
- **CLI & Agent UX:** `scainer init` (auto-detects agents & creates starter `dry-run` config; merges into existing Claude Code settings and Cursor hooks, and never overwrites an earlier `.bak` backup), `scainer doctor` (verifies policy, `failClosed` hooks, and gateway `/healthz`), `scainer report` (turns `scainer-audit.jsonl` into text, Markdown, JSON, or print-to-PDF HTML Shadow Risk Audit reports).
- **Audit:** JSONL metadata only. Matched secret values are never logged.

## Install

```bash
# From source (Go 1.25+)
make build

# Or download a pre-built binary from GitHub Releases, or use the installer:
# curl -fsSL https://raw.githubusercontent.com/arifi99/scainer/main/scripts/install.sh | sh
```

## Quick start

```bash
# 1. Auto-detect agents and initialize a dry-run policy + hooks
scainer init

# 2. Verify policy and hook integrity
scainer doctor

# 3. Start the LLM API gateway
scainer serve -policy policy.yaml

# 4. (Optional) Wrap existing stdio MCP servers in .cursor/mcp.json or .mcp.json
scainer gen mcp -in .cursor/mcp.json -write

# 5. Generate a 7-day Shadow Risk Audit report
scainer report -days 7 -format html -out scainer-report.html
```

Start in `mode: dry-run` to see what would be flagged. In this mode `scainer init` only adds audit hooks to Claude Code: it does not block file reads or route Claude through the gateway, so nothing breaks if the gateway is not running. The hooks audit prompts and tool inputs; to also audit full API traffic during a pilot, start `scainer serve` and set `ANTHROPIC_BASE_URL` yourself.

To enforce, set `mode: enforce` in `policy.yaml` and run `scainer init` again. That adds the `Read(...)` deny rules and gateway routing to `.claude/settings.local.json`, so keep `scainer serve` running from then on.

## Agent coverage

| Agent | Status | Notes |
|---|---|---|
| Claude Code | supported | Gateway via `ANTHROPIC_BASE_URL`; `UserPromptSubmit` & `PreToolUse` hooks; deny rules; `gen claude`. |
| Codex | scaffolded | `gen codex -kind config|requirements`, `hook codex`. Gateway routing is advisory (requirements.toml cannot pin the base URL). A generated hook runs only after the user trusts it in `/hooks`. Lab results: [docs/test-results.md](docs/test-results.md). See [docs/spikes/codex-cursor.md](docs/spikes/codex-cursor.md). |
| Cursor | supported | `gen cursor` (`hooks.json`, `failClosed: true`) and `hook cursor`: prompt, file read, Tab file read, shell, MCP, and `preToolUse` (`Write|Delete`) for self-protection. Gateway not supported (Cursor backend sees prompts first). Lab-tested: prompt, read, shell, fail-closed. See [docs/test-results.md](docs/test-results.md). |

Verify every agent's config format against current vendor docs before relying on it (see [docs/vendor-release-checklist.md](docs/vendor-release-checklist.md)).

## Known limits (be honest with users)

- `br` request encoding is rejected fail-closed (`415`); `identity`, `gzip`, `deflate`, and `zstd` are supported.
- In `enforce` mode, generated Claude Code and Codex hooks end in `|| exit 2`, so they block if the `scainer` binary is missing or crashes. Hooks generated in `dry-run` mode or by earlier versions let everything through in that case: regenerate them when you switch to `enforce` (`scainer doctor` warns). A hook that times out can still let the action through.
- Hooks cannot rewrite prompts, so `redact` acts as `block` in hooks. Codex hooks were lab-tested against a mock provider only. `gen codex` does not emit its `UserPromptSubmit` hook yet, so only tool calls are scanned there.
- `Read(...)` deny rules do not stop a shell command from reading a file. Use sandboxing for that.
- **Self-protection** (`self_protection`, default `block`) denies shell commands and tool calls that *mention* agent guardrail files. A determined local admin can still edit unmanaged files by hand; enterprise-managed/MDM hooks are the strong option (Phase 4).
- **Shell output** is not scanned by any agent adapter: Cursor has no output hook (confirmed in lab, U10).
- **Cursor Tab** hook runs on every completion request and is fail-closed; check editor latency before enabling by default.
- Agents that cannot be pointed at the gateway bypass it. Pair with network-level controls.
- Regex and entropy detection misses unstructured proprietary IP (semantic classifier planned in Phase 5).

## Layout

```
cmd/scainer              CLI entrypoint
internal/policy          policy schema, load, validate
internal/detect          Detector interface, Gitleaks-grade secrets, PII, entropy/checksums
internal/engine          apply policy to text, allowlists, placeholder Vault
internal/gateway         per-API reverse proxy (JSON + streaming SSE)
internal/mcpproxy        bidirectional stdio & HTTP/SSE MCP proxy + config wrapper
internal/adapters/...    per-agent adapters + golden contract tests
internal/setup           scainer init & scainer doctor
internal/report          Shadow Risk Audit aggregator & text/MD/HTML renderers
internal/pathmatch       gitignore-style path matcher
internal/audit           JSONL metadata-only audit log
```

## Development

```bash
make test
make test-race
make bench
make vet
make lint
```

## Roadmap, Security & License

- **Roadmap:** [docs/roadmap/README.md](docs/roadmap/README.md)
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **License:** [Apache-2.0](LICENSE)
