# Spike: Codex and Cursor traffic paths

Date: 2026-11-26. Method: web search of vendor docs, forum posts, and third-party guides. **Nothing here was tested live.** Codex is not installed locally. Cursor is installed (`/Applications/Cursor.app`) but was not exercised. Treat every claim as "documented or reported", not "verified". Re-check against current vendor docs and your installed versions before building on it.

## Summary

| | Gateway works? | Client-side control | Verdict |
|---|---|---|---|
| Codex | Yes, via config | `requirements.toml` (admin-enforced) | Adapter is feasible. Medium effort. |
| Cursor | Only partly, and it is the wrong choke point | Hooks (`beforeSubmitPrompt`, `beforeReadFile`) | Build hooks adapter. Do not rely on the gateway. |

## Codex

**Gateway routing: supported.**
- Redirect the built-in provider with a top-level `openai_base_url` in `config.toml`, or define `[model_providers.<id>]` with `base_url`, `env_key`, `wire_api = "responses"` and set `model_provider`.
- Custom provider IDs cannot reuse `openai`, `ollama`, `lmstudio`.
- Our gateway already has `/v1/responses` and `/v1/chat/completions` routes.

**Gotchas that affect the adapter**
- Codex ignores `openai_base_url`, `model_provider`, `model_providers` in a project-level `.codex/config.toml`. The generator must target user-level `~/.codex/config.toml` (or a profile), not the repo.
- Some gateways need `requires_openai_auth = false` (third-party report).
- Custom providers get no model list unless `model_catalog_url` is set (newer versions).

**Enforcement: `requirements.toml`**
- System file: `/etc/codex/requirements.toml` (Unix), `%ProgramData%\OpenAI\Codex\requirements.toml` (Windows). macOS MDM can deliver it. Cloud-managed policy exists for ChatGPT Business/Enterprise.
- Documented scope: approval policy, sandbox mode, web search, network access, MCP allowlist, feature pins. Users cannot override requirements.
- Cloud-managed policy is best-effort: if the fetch fails, Codex runs without it. Strict enforcement needs the local file.
- Docs disagree on layer precedence. Check the configuration reference.

**Open questions (test with a real install)**
1. Can `requirements.toml` pin `model_provider` / base URL so users cannot unset the gateway? Not found in search results. If not, a user can bypass the gateway by editing their own config.
2. With ChatGPT-account login (not API key), does Codex still honor the base URL, or does it call a different backend? Unverified.
3. Does the Responses API path need anything beyond HTTP + SSE (for example WebSocket)? Unverified.
4. Does Codex offer prompt or tool hooks like Claude Code? Not researched.

## Cursor

**Gateway routing: weak fit.**
- "Override OpenAI Base URL" still routes through Cursor's backend, which builds the final prompt and then calls your endpoint (Cursor staff reply, quoting its Data Use and Privacy overview).
- Consequences for scainer:
  1. The gateway must be reachable from Cursor's servers. A localhost gateway will not work (third-party write-up). Needs a hosted or tunneled gateway.
  2. By the time the gateway sees the prompt, Cursor's backend already has it. The gateway can stop data reaching the model provider, not Cursor.
  3. The override is global: reports say it can break Anthropic BYOK and Cursor-managed models while on.
- Net: for Cursor, gateway scanning is low value for a DLP product.

**Hooks: the real control point**
- Cursor docs describe hooks including `beforeSubmitPrompt` (validate prompts) and `beforeReadFile` / `afterFileEdit` (file access and edits). A third-party reference says `beforeReadFile` can return allow or deny.
- Enterprise and team hooks exist (system-wide managed hooks, dashboard-distributed team hooks, MDM distribution).
- **Reported bug:** in interactive `cursor-agent`, an enterprise or team `beforeSubmitPrompt` hook may only fire if a user or project `hooks.json` also defines that event. `-p` mode reportedly not covered either. Unconfirmed status. Test IDE and CLI separately.
- Enterprise `hooks.json` path is inconsistent across sources (`/Library/Application Support/Cursor/hooks.json` vs `/etc/cursor/hooks.json`). Confirm in official docs.
- Exact hook input/output JSON schema not captured here. Read the official hooks doc before writing the adapter.

## Recommendations

1. **Codex adapter (next):** `scainer gen codex` emits a `config.toml` provider snippet plus a `requirements.toml` snippet. Resolve open question 1 first, since it decides whether the gateway is enforceable or advisory.
2. **Cursor adapter:** `scainer hook cursor` plus `scainer gen cursor` (hooks.json). Skip gateway support. Prioritize `beforeSubmitPrompt` and `beforeReadFile`. Add a test matrix: IDE, `cursor-agent`, `cursor-agent -p`, with and without user-level hooks.json.
3. **Product messaging:** do not claim gateway-level protection for Cursor. Cursor sees prompts before any gateway. Hooks are client-side and a user with local control may be able to disable user-level hooks; managed enterprise hooks are the stronger option. Pair with network DLP for the gap.
4. **Reality check for the roadmap:** per-agent enforcement strength differs (Claude Code managed settings, Codex requirements.toml, Cursor enterprise hooks). The "one policy" promise holds; the "same guarantee everywhere" promise does not.

## Sources

- [Codex advanced configuration](https://developers.openai.com/codex/config-advanced.md)
- [Codex sample configuration](https://developers.openai.com/codex/config-sample.md)
- [Codex configuration reference](https://developers.openai.com/codex/config-reference)
- [Codex managed configuration](https://developers.openai.com/codex/enterprise/managed-configuration)
- [LiteLLM: Codex CLI setup](https://docs.litellm.ai/docs/proxy/client_setup/codex_cli)
- [Cloudflare AI Gateway: Codex](https://developers.cloudflare.com/ai-gateway/integrations/coding-agents/openai-codex/)
- [Cursor forum: Override OpenAI Base URL](https://forum.cursor.com/t/override-openai-base-url/152006)
- [Cursor forum: Cursor-managed models routed through Override OpenAI Base URL](https://forum.cursor.com/t/cursor-managed-models-are-routed-through-override-openai-base-url/169088)
- [DEV: why localhost does not work as base URL in Cursor](https://dev.to/orchidfiles/why-localhost-doesnt-work-as-openai-base-url-in-cursor-and-how-to-fix-it-589e)
- [Vercel AI Gateway: Cursor](https://vercel.com/docs/ai-gateway/coding-agents/cursor)
- [Cursor hooks docs](https://cursor.com/docs/hooks)
- [Cursor third-party hooks](https://cursor.com/docs/agent/third-party-hooks)
- [Cursor forum: CLI does not run enterprise or team beforeSubmitPrompt hooks](https://forum.cursor.com/t/cursor-cli-does-not-run-enterprise-or-team-beforesubmitprompt-hooks/173219)
- [GitButler: Cursor hooks deep dive](https://blog.gitbutler.com/cursor-hooks-deep-dive)

## Update 2026-11-26: Cursor hooks schema (from cursor.com/docs/hooks)

Read in full by a fetch subagent. Facts used by the adapter:
- `hooks.json`: `{"version": 1, "hooks": {"<event>": [{"command", "failClosed", "matcher", "timeout"}]}}`.
- Permission hooks (`beforeReadFile`, `beforeShellExecution`, `beforeMCPExecution`) reply `{"permission": "allow|deny"}`. `beforeSubmitPrompt` replies `{"continue": bool}`. Exit code 2 denies. Invalid JSON from a permission hook blocks.
- Crash, timeout, or other non-zero exit **fails open** unless `failClosed: true`. The adapter sets it.
- `beforeSubmitPrompt` cannot rewrite the prompt. Redact therefore acts as block.
- Enterprise hooks.json: macOS `/Library/Application Support/Cursor/hooks.json`, Linux `/etc/cursor/hooks.json`, Windows `C:\ProgramData\Cursor\hooks.json`. Priority: Enterprise, Team, Project, User. Team (dashboard) hooks take no `failClosed` or `matcher`.
- Tab completions fire only `beforeTabFileRead` / `afterTabFileEdit`. Not covered by the adapter yet.
- Cloud agents do not run `beforeMCPExecution`; user-level hooks.json is unavailable there.

Still not documented: `cursor-agent` CLI hook coverage beyond `workspaceOpen`, whether users can disable enterprise or team hooks, default timeout, tool output control for shell (`afterShellExecution` has no output field, so shell output reaches the model unscanned).
