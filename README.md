# scainer

One sensitive-data policy, enforced across AI coding agents.

Status: early scaffold. Not production-ready, not security-audited.

## How it works

```
policy.yaml ──► engine (detectors + actions) ──┬─► gateway   (proxy for LLM APIs)
                                               ├─► hooks     (Claude Code)
                                               └─► generators (agent-native config)
```

- **Policy**: one YAML file. Rules, actions (`log | warn | redact | block`), blocked file paths, gateway routes.
- **Engine**: runs detectors, picks the strongest action, can produce a redacted copy.
- **Gateway**: reverse proxy for Anthropic and OpenAI-style APIs. Scans request bodies, then blocks, redacts, or forwards. Streaming responses pass through.
- **Claude Code adapter**: `UserPromptSubmit` and `PreToolUse` hooks, plus a generator for managed settings (deny rules, hooks, base URL).
- **Audit**: JSONL, metadata only. Matched values are never logged.

## Quick start

```bash
make build
./bin/scainer validate -policy policy.example.yaml
echo "token ghp_$(printf 'a%.0s' {1..36})" | ./bin/scainer check -policy policy.example.yaml
./bin/scainer gen claude -policy policy.example.yaml -gateway http://127.0.0.1:8787
./bin/scainer serve -policy policy.example.yaml
```

Start in `mode: dry-run` to see what would be flagged, then switch to `enforce`.

## Agent coverage

| Agent | Status | Notes |
|---|---|---|
| Claude Code | scaffolded | Gateway via `ANTHROPIC_BASE_URL`; hooks; deny rules. |
| Codex | scaffolded | `gen codex -kind config|requirements`, `hook codex`. Gateway routing is advisory (requirements.toml cannot pin the base URL). Hook payload and ChatGPT-login behavior unverified. See docs/spikes/codex-cursor.md. |
| Cursor | scaffolded | `gen cursor` (hooks.json, failClosed) and `hook cursor`: prompt, file read, shell, MCP. Gateway not supported (Cursor backend sees prompts first). cursor-agent CLI coverage undocumented. See docs/spikes/codex-cursor.md. |

Verify every agent's config format against current vendor docs before relying on it.

## Known limits (be honest with users)

- Gateway scans the **raw request body**, not parsed messages. Escaped content in JSON can evade regex rules. Next: per-API message parsing.
- **No response scanning** yet.
- Compressed request bodies are rejected (fail closed).
- Hooks cannot rewrite prompts, so `redact` acts as `block` in hooks. Codex hook support is assumed to mirror Claude Code and is untested; Codex pre-prompt hooks are not documented, so only tool calls are scanned there.
- `Read(...)` deny rules do not stop a shell command from reading a file. Use sandboxing for that.
- Agents that cannot be pointed at the gateway bypass it. Pair with network-level controls.
- Regex and keyword detection misses context-dependent secrets.

## Roadmap

1. Per-API request parsing (Anthropic Messages, OpenAI Chat/Responses).
2. Embed the gitleaks rule set as detectors.
3. Codex adapter, Cursor spike.
4. Response-side scanning with chunk-window matching for SSE.
5. MCP proxy (scan tool inputs and outputs).
6. Context-aware detection (classifier or LLM-judge), PII (Presidio sidecar).
7. Dashboard, SSO, MDM deployment guide.

## Layout

```
cmd/scainer              CLI entrypoint
internal/policy          policy schema, load, validate
internal/detect          Detector interface, regex/keyword, builtin secrets
internal/engine          apply policy to text
internal/gateway         reverse proxy
internal/adapters/...    per-agent adapters
internal/audit           JSONL audit log
```

## Development

```bash
make test
make vet
```
