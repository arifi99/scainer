# Phase 0: Foundation, Lab Verification & OSS v0.1

| Field | Value |
|---|---|
| **Status** | In Progress (OSS & CI Ready — awaiting GitHub push & `v0.1.0` tag) |
| **Owner** | Solo Founder + AI Pair-Programmer |
| **Target Horizon** | Weeks 1–3 |
| **Primary Goal** | Close existing lab gaps, harden the Go repository, and ship a trustworthy `v0.1.0` open-source release |
| **Key Metric** | `100%` lab test closure + automated cross-platform `v0.1.0` release |
| **Depends On** | Current `0.0.1-dev` scaffold |

> **Note:** Do not build cloud dashboards or new agents yet. First prove every existing claim in [test-results.md](../test-results.md) and make `scainer` effortless to install and verify.

---

## 1. Lab Verification Closure

> **Note:** macOS-only lab tests are deferred/skipped (no macOS lab machine currently available). These will be revisited once a macOS test environment or CI runner is wired up.

Close all open follow-ups from [test-plan.md](../test-plan.md) and [test-results.md](../test-results.md):

- [ ] **Cursor Tab & Self-Protection (T1–T3):** Deferred (macOS lab unavailable) — verify `beforeTabFileRead` latency/UX and `preToolUse` (`Write|Delete`) self-protection rules.
- [ ] **Cursor Hook Reload (U9):** Deferred (macOS lab unavailable) — verify whether a new chat or editor restart drops hooks after `.cursor/hooks.json` is deleted.
- [ ] **Cursor UI Wording (U1/U2):** Deferred (macOS lab unavailable) — record exact UI error/block messages shown on `beforeSubmitPrompt` and `beforeReadFile` denials.
- [ ] **Codex Logged-In Verification (X1–X10):** Authenticate Codex in an isolated lab home and run the full test matrix.
- [ ] **Codex WebSocket Decision (X6):** Determine whether real Codex turns use WebSocket or HTTPS fallback; decide between implementing WebSocket proxying in Phase 1 or enforcing `supports_websockets = false` in generated `config.toml`.
- [ ] **Claude Code Lab Verification:** Run an end-to-end lab pass against current Claude Code (`UserPromptSubmit`, `PreToolUse`, `ANTHROPIC_BASE_URL`, `settings.json` deny rules) and document results in [test-results.md](../test-results.md).

---

## 2. Open-Source Hygiene & Governance

- [x] **Choose & Add `LICENSE`:** Added **Apache 2.0** (`LICENSE`).
- [x] **Add `SECURITY.md`:** Published vulnerability disclosure policy (`baftiu99@gmail.com`), response SLAs, and supported-version table.
- [x] **Add `CONTRIBUTING.md` & Templates:** Added DCO (`git commit -s`) guidelines, PR checklist, and GitHub issue/PR templates (`.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md`).
- [x] **Polish Root [README.md](../../README.md):** Added install instructions, roadmap/security/contributing links, and Apache-2.0 license section.

---

## 3. CI/CD & Code Quality Gates

- [x] **GitHub Actions CI Workflow (`.github/workflows/ci.yml`):** Configured for Linux, macOS, and Windows:
  - `go test -race ./...`
  - `go vet ./...`
  - `golangci-lint` (`.golangci.yml`)
  - `govulncheck ./...`
- [x] **Pre-commit / Makefile Targets:** Updated `Makefile` with `test-race`, `lint`, and `vulncheck` targets.
- [x] **Dependabot (`.github/dependabot.yml`):** Automated weekly `gomod` and `github-actions` updates.

---

## 4. Cross-Platform Releases & Distribution

- [x] **GoReleaser Pipeline (`.goreleaser.yaml` & `.github/workflows/release.yml`):** Configured reproducible builds for `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, and `windows/amd64`, with `var version` injection in `cmd/scainer/main.go`.
- [x] **Checksums & Provenance:** Configured `checksums.txt` (SHA256) and `actions/attest-build-provenance@v2` in `release.yml`.
- [x] **Package Managers & Installer:** Added `scripts/install.sh` (with SHA256 verification) and ready-to-uncomment Homebrew tap / Scoop templates in `.goreleaser.yaml`.
- [ ] **Code Signing Plan:** Set up Apple Developer ID (for macOS notarization) and Windows Authenticode signing roadmap ahead of Phase 4 MDM packaging.

---

## Exit Criteria

- [ ] Repository pushed to GitHub (`arifi99/scainer` configured) and CI green on `main`.
- [ ] `v0.1.0` tagged and installable via binary download and `scripts/install.sh`.
- [x] `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, CI workflows, and GoReleaser config merged into `main`.

---

**Next:** [Phase 1: SOTA Core Engine & Gateway](phase-1-core-engine.md)
