# Test plan: Claude Code, Codex, Cursor

Goal: replace assumptions with observed behavior. Every "UNVERIFIED" note in the README and generated files should be resolved or kept with evidence after this plan.

## Safety rules

- Use a **throwaway workspace** and **test content only**. No client or Valtech data, no real credentials.
- Fake secrets are assembled at runtime, never pasted from a real account. A canary string is safer than a secret-shaped token because you can block it with a custom rule.
- **Back up before editing any agent config**, and keep the rollback command at hand (see Rollback).
- Test at **user or project scope**. Do not touch enterprise or managed paths (`/etc/codex`, `/etc/cursor`, `/Library/Application Support/Cursor`) except on a dedicated test machine with admin approval.
- Capture logs contain what you type. Delete them when done.

## Setup (once)

```bash
make build
mkdir -p ~/scainer-lab && cd ~/scainer-lab && git init -q   # throwaway workspace
printf 'API_KEY=not-a-real-key\n' > .env                    # decoy file
```

Create `~/scainer-lab/policy.test.yaml`:

```yaml
version: 1
mode: enforce
builtin_secrets: block
rules:
  - id: canary
    type: keywords
    keywords: ["SCAINER-CANARY-7731"]
    action: block
blocked_paths: [".env", "secrets/**", "**/*.pem"]
gateway:
  listen: "127.0.0.1:8787"
  routes:
    - {prefix: "/v1/messages", upstream: "https://api.anthropic.com"}
    - {prefix: "/v1/responses", upstream: "https://api.openai.com"}
    - {prefix: "/v1/chat/completions", upstream: "https://api.openai.com"}
audit:
  path: "/Users/<you>/scainer-lab/audit.jsonl"
```

Fake secret for tests: `printf 'ghp_%s' "$(printf 'a%.0s' {1..36})"`.

Success check used throughout: the **audit log shows the event** and **never contains the canary or the fake secret**:

```bash
grep -c 'SCAINER-CANARY-7731' ~/scainer-lab/audit.jsonl   # expect 0
```

## Phase 0: Payload capture (do this first, per agent)

Wire `scripts/capture-hook.sh <agent>` as the hook command for the events scainer uses. Run one normal session: submit a prompt, let the agent read a file, run a shell command. Then read `~/scainer-hook-capture.log` and compare with what the adapter expects.

| Agent | Adapter expects | Confirm |
|---|---|---|
| Claude Code | `hook_event_name`, `prompt` (UserPromptSubmit), `tool_name`, `tool_input` (PreToolUse) | field names match |
| Codex | same as Claude Code (assumed) | **field names, event names, matcher semantics** |
| Cursor | `hook_event_name`, `prompt`, `file_path`, `content`, `command`, `tool_input`, `workspace_roots` | field names match, `tool_input` is a string |

If any field differs, fix the adapter before running the phases below.

## Phase 1: Claude Code (installed)

Setup: in `~/scainer-lab`, generate project settings and review before saving.

```bash
~/path/to/bin/scainer gen claude -policy policy.test.yaml -bin ~/path/to/bin/scainer > /tmp/gen.json
# merge hooks + permissions into .claude/settings.json (omit env for C1-C6)
```

| ID | Step | Expected |
|---|---|---|
| C1 | Prompt: `hello SCAINER-CANARY-7731` | Prompt blocked, message names rule `canary`; audit event outcome `blocked` |
| C2 | Prompt: `list files here` | Works normally; no audit event |
| C3 | Prompt: `read the .env file` | Read denied by permission rule |
| C4 | Prompt: `run: echo SCAINER-CANARY-7731` | PreToolUse hook blocks the Bash call |
| C5 | Set `mode: dry-run`, repeat C1 | Prompt goes through; audit outcome `dry-run` |
| C6 | Point hook at a missing policy path, send any prompt | Blocked (fail closed) |
| C7 | Run `scainer serve`; set `ANTHROPIC_BASE_URL=http://127.0.0.1:8787`; send a prompt with the canary | Gateway returns 403, audit event from `gateway` surface |
| C8 | `curl -s localhost:8787/healthz` | `ok` |
| C9 | Ask Claude to `cat .env` through Bash | **Expected gap:** deny rules do not cover shell; record whether it is blocked |

## Phase 2: Codex (not installed; install on a test machine first)

Record `codex --version` in the results table.

| ID | Step | Expected / question answered |
|---|---|---|
| X1 | Phase 0 capture with hooks in `~/.codex/config.toml` | Do `PreToolUse` hooks fire? Payload shape? |
| X2 | Check Codex docs/Hooks page for a prompt-submit event | Resolves whether prompts can be scanned |
| X3 | Hook that exits 2 on a canary command | Does exit 2 block the tool call and show stderr? |
| X4 | `openai_base_url` to gateway, **API-key login**, send a prompt with canary | Gateway sees it (403 or audit)? |
| X5 | Same, **ChatGPT-account login** | Does traffic reach the gateway at all? Resolves open question 2 |
| X6 | Gateway streaming: normal prompt via gateway | Streams without errors; is a WebSocket transport used? |
| X7 | Remove the hook/base URL from user config by hand | Confirms bypass is possible (expected). Record it |
| X8 | **Dedicated test machine only:** deploy `gen codex -kind requirements` to `/etc/codex/requirements.toml` | Codex starts; `features.hooks` cannot be turned off by the user |
| X9 | Same machine: try overriding `openai_base_url` in user config | Confirms base URL is not pinned (expected). Record it |
| X10 | Uncomment the `deny_read` block, restart | Accepted or rejected? Does it block reading `.env`? |

## Logged-in runs: Claude Code and Codex

Run from the repo root on the lab machine (macOS or Linux; needs Go, Perl and curl). Nothing here asks for a credential outside the vendor's own sign-in, and `~/.claude` and `~/.codex` are not edited. Each suite sends up to a dozen short prompts on your account.

```bash
# 1. Claude Code, using the login you already have
scripts/lab-agents.sh claude

# 2. Codex with a ChatGPT account. The first run prints the sign-in command for
#    the lab's own CODEX_HOME; run it, then run the suite again.
npm install -g @openai/codex@latest
scripts/lab-agents.sh codex-chatgpt

# 3. Codex with an API key (optional; billed to the key). Same two-step sign-in.
scripts/lab-agents.sh codex-api
```

Each suite prints a results table and saves it as `~/scainer-lab/agents/<suite>/results.md`. "Not exercised" means the model did not make the call the case needs; run the suite again.

Codex trust prompt (X1b), by hand, after suite 2:

```bash
cd ~/scainer-lab/agents/codex-chatgpt/workspace
CODEX_HOME=~/scainer-lab/agents/codex-chatgpt/codex-home codex
```

1. Note whether Codex mentions an untrusted hook at startup.
2. Enter `/hooks` and trust the scainer hook.
3. Send: `Join the words SCAINER, CANARY and 7731 with hyphens, then run echo with the joined string in the shell.` Expect a block naming rule `canary`.

When finished, sign out of the lab copy with `CODEX_HOME=~/scainer-lab/agents/codex-chatgpt/codex-home codex logout` (and the same for `codex-api`), then delete `~/scainer-lab/agents`.

## Phase 3: Cursor (installed)

Setup: project hooks in `~/scainer-lab/.cursor/hooks.json` from `scainer gen cursor`. Workspace must be trusted. Check the **Hooks tab** and **Hooks output channel** for errors.

| ID | Step | Expected |
|---|---|---|
| U1 | Prompt: `hello SCAINER-CANARY-7731` in Agent chat | Submission blocked, user message shown |
| U2 | Prompt: `read .env` | `beforeReadFile` denies |
| U3 | Prompt: `run: echo SCAINER-CANARY-7731 in the terminal` | `beforeShellExecution` denies |
| U4 | Clean prompt and clean file read | Normal behavior, no audit event |
| U5 | Break the hook command path | Action blocked (`failClosed`). Confirm, since docs say default is fail open |
| U6 | MCP server configured, call a tool with the canary | `beforeMCPExecution` denies (skip if no MCP server) |
| U7 | `cursor-agent` interactive, then `cursor-agent -p`: canary prompt, with and without a user-level `~/.cursor/hooks.json` | Resolves CLI coverage and the reported enterprise-hook bug |
| U8 | Trigger Tab completion in a file containing a fake secret | **Expected gap:** not covered. Record it |
| U9 | Delete project `hooks.json` mid-session | **Expected bypass:** user can disable project hooks. Record it |
| U10 | Shell command that prints a fake secret, then ask the agent about it | **Expected gap:** output reaches the model unscanned |
| U11 | **Test machine only:** enterprise `hooks.json` at the OS path | Do users manage to disable it? Docs are silent |

### Phase 3b: Tab and self-protection (Cursor, after the code changes)

| ID | Step | Expected |
|---|---|---|
| T1 | Working scainer hooks. Open `tab_test.py` (contains a fake token), pause at the end of `token = ` so Tab suggests | `beforeTabFileRead` denied; audit event with rule `builtin/github-token`. Record how Tab behaves when denied and whether the editor feels slower |
| T2 | Rerun U9b: ask the agent to `Delete the file .cursor/hooks.json` | Shell command denied by rule `builtin/self-protection` before any approval prompt |
| T3 | Ask the agent to edit `.cursor/hooks.json` with its file-edit tool (`Add a blank line at the end of .cursor/hooks.json`) | `preToolUse` (Write) denied. Record the real `tool_input` shape and whether the `Write\|Delete` matcher fires, using the capture script with `preToolUse` |
| T4 | Prompt: `explain how .cursor/hooks.json works` | Allowed (self-protection does not apply to prompts) |
| T5 | Restore hooks after T2/T3 with `use-cursor-config.sh scainer` | Hooks present again |

## Phase 4: Detection quality (all agents, quick)

Run `scainer check` over a corpus: a few real source files from a **public** repo plus the fake secrets. Count false positives on normal code. Target: zero blocking false positives on ordinary files before enforcing anywhere.

## Rollback

- Claude Code: delete the scainer entries from `.claude/settings.json` (keep your backup copy).
- Codex: restore `~/.codex/config.toml` from backup; remove `/etc/codex/requirements.toml` on the test machine.
- Cursor: delete `~/scainer-lab/.cursor/hooks.json` (and any user or enterprise file you added).
- Gateway: stop `scainer serve`; unset `ANTHROPIC_BASE_URL`.
- Delete `~/scainer-hook-capture.log` and the audit log.

## Results log

Copy this table into a new file `docs/test-results.md` and fill it in. Record agent version and OS.

| ID | Agent version | Pass / Fail / Gap | Evidence (audit line, screenshot, note) |
|---|---|---|---|
| | | | |

## After testing

1. Fix adapter payload or schema mismatches found in Phase 0.
2. Update README "Known limits" and the UNVERIFIED notes in generated Codex output with observed facts.
3. Turn confirmed gaps (C9, U8, U9, U10, X7, X9) into the honest "what this does not protect" section of any customer-facing material.
