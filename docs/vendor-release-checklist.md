# Vendor Release Smoke-Test Checklist (15-Minute Runbook)

Run this checklist whenever **Claude Code**, **Cursor**, or **Codex** ships a major update or changes its hook/config schema.

## 1. Capture Fresh Hook Payloads
- [ ] Point the updated agent at [scripts/capture-hook.sh](../scripts/capture-hook.sh) in an isolated test workspace (never a production repo with real secrets).
- [ ] Exercise each supported event:
  - **Cursor:** `beforeSubmitPrompt`, `beforeReadFile`, `beforeTabFileRead`, `beforeShellExecution`, `beforeMCPExecution`, `preToolUse`.
  - **Claude Code / Codex:** `UserPromptSubmit`, `PreToolUse` (shell + file write/delete).

## 2. Diff Against Golden Fixtures
- [ ] Compare captured JSON keys and types against:
  - `internal/adapters/cursor/testdata/*.json`
  - `internal/adapters/claudecode/testdata/*.json`
- [ ] Check whether any field was renamed, nested differently, or added (especially `hook_event_name`, `tool_name`, `tool_input`, `file_path`, `command`, `prompt`, `content`).
- [ ] Check whether generated config schemas changed (`hooks.json`, `settings.json`, `config.toml`, `requirements.toml`).

## 3. Sanitize & Update Fixtures + Adapters
- [ ] Strip any local paths/emails/tokens from newly captured payloads and replace any test secret with `SCAINER-CANARY-7731`.
- [ ] Add or update the corresponding fixture in `testdata/` and update the adapter if needed.
- [ ] Run contract & full test suite:
  ```bash
  go test -race -v ./internal/adapters/...
  go test ./...
  go vet ./...
  ```
- [ ] Record the tested vendor version and results in [docs/test-results.md](test-results.md).
