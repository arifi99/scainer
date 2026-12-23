// Package setup implements zero-friction onboarding (`scainer init`) and
// self-diagnostics (`scainer doctor`).
package setup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"scainer/internal/adapters/claudecode"
	"scainer/internal/adapters/codex"
	"scainer/internal/adapters/cursor"
	"scainer/internal/policy"
)

// InitOptions configures RunInit.
type InitOptions struct {
	WorkDir    string
	PolicyPath string
	Mode       string   // "dry-run" (default) | "enforce"
	Agents     []string // empty => auto-detect
	GatewayURL string   // default http://127.0.0.1:8787
	BinPath    string   // default "scainer"
	Force      bool     // overwrite existing policy file
}

// InitResult summarizes what RunInit created or updated.
type InitResult struct {
	PolicyPath     string
	PolicyCreated  bool
	Mode           string // mode of the policy in effect, which may predate this run
	DetectedAgents []string
	WrittenFiles   []string
	UnchangedFiles []string // already up to date, not rewritten
	BackedUpFiles  []string
	Notes          []string
}

const starterPolicyTemplate = `version: 1

# Start in dry-run to observe what is flagged, then switch to enforce.
mode: %s

builtin_secrets: block
builtin_pii: off
self_protection: block

blocked_paths:
  - ".env"
  - ".env.*"
  - "secrets/**"
  - "**/*.pem"
  - "**/*.key"

gateway:
  listen: "127.0.0.1:8787"
  routes:
    - prefix: "/v1/messages"
      upstream: "https://api.anthropic.com"
    - prefix: "/v1/chat/completions"
      upstream: "https://api.openai.com"
    - prefix: "/v1/responses"
      upstream: "https://api.openai.com"

audit:
  path: "scainer-audit.jsonl"
`

// DetectAgents checks for Cursor, Claude Code, and Codex in workDir, homeDir,
// and PATH.
func DetectAgents(workDir, homeDir string) []string {
	var found []string
	hasDir := func(name string) bool {
		if workDir != "" {
			if _, err := os.Stat(filepath.Join(workDir, name)); err == nil {
				return true
			}
		}
		if homeDir != "" {
			if _, err := os.Stat(filepath.Join(homeDir, name)); err == nil {
				return true
			}
		}
		return false
	}
	hasBin := func(name string) bool {
		_, err := exec.LookPath(name)
		return err == nil
	}

	if hasDir(".cursor") || hasBin("cursor") {
		found = append(found, "cursor")
	}
	if hasDir(".claude") || hasBin("claude") {
		found = append(found, "claude")
	}
	if hasDir(".codex") || hasBin("codex") {
		found = append(found, "codex")
	}
	return found
}

// RunInit initializes policy.yaml (if missing or Force) and writes agent hook
// configurations for detected or explicitly requested agents. Claude Code
// settings and Cursor hooks are merged into the existing file; the Codex
// fragment is scainer's own file and is replaced.
// Whenever an existing file changes, its previous contents are saved next to
// it, and earlier backups are never overwritten.
//
// With a dry-run policy, Claude Code only gets the audit hooks: deny rules and
// gateway routing change how it behaves, so they are added in enforce mode.
func RunInit(opts InitOptions) (*InitResult, error) {
	if opts.WorkDir == "" {
		opts.WorkDir = "."
	}
	if opts.PolicyPath == "" {
		opts.PolicyPath = "policy.yaml"
	}
	if opts.Mode == "" {
		opts.Mode = policy.ModeDryRun
	}
	if opts.Mode != policy.ModeDryRun && opts.Mode != policy.ModeEnforce {
		return nil, fmt.Errorf("init: mode must be %q or %q, got %q", policy.ModeDryRun, policy.ModeEnforce, opts.Mode)
	}
	if opts.GatewayURL == "" {
		opts.GatewayURL = "http://127.0.0.1:8787"
	}
	if opts.BinPath == "" {
		opts.BinPath = "scainer"
	}

	polPath := opts.PolicyPath
	if !filepath.IsAbs(polPath) {
		polPath = filepath.Join(opts.WorkDir, polPath)
	}

	res := &InitResult{PolicyPath: polPath}

	if _, err := os.Stat(polPath); os.IsNotExist(err) || opts.Force {
		if err := os.MkdirAll(filepath.Dir(polPath), 0o750); err != nil {
			return nil, fmt.Errorf("init: mkdir policy dir: %w", err)
		}
		content := fmt.Sprintf(starterPolicyTemplate, opts.Mode)
		if err := os.WriteFile(polPath, []byte(content), 0o600); err != nil {
			return nil, fmt.Errorf("init: write policy: %w", err)
		}
		res.PolicyCreated = true
	}

	p, err := policy.Load(polPath)
	if err != nil {
		return nil, err
	}
	res.Mode = p.Mode
	absPolicy, err := filepath.Abs(polPath)
	if err != nil {
		absPolicy = polPath
	}

	homeDir, _ := os.UserHomeDir()
	targets := opts.Agents
	if len(targets) == 0 {
		targets = DetectAgents(opts.WorkDir, homeDir)
	}
	res.DetectedAgents = targets
	if len(targets) == 0 {
		res.Notes = append(res.Notes, "No AI coding agents auto-detected; pass -agents cursor,claude,codex to generate configs explicitly.")
		return res, nil
	}

	for _, raw := range targets {
		agent := strings.ToLower(strings.TrimSpace(raw))
		if agent == "" {
			continue
		}
		hookCmd := fmt.Sprintf("%s hook %s -policy %s", shellQuote(opts.BinPath), agent, shellQuote(absPolicy))

		switch agent {
		case "cursor":
			dest := filepath.Join(opts.WorkDir, ".cursor", "hooks.json")
			if _, err := res.merge(dest, func(existing []byte) ([]byte, error) {
				return cursor.MergeHooks(existing, cursor.GenerateHooks(hookCmd))
			}); err != nil {
				return nil, err
			}

		case "claude":
			if err := res.initClaude(p, opts, hookCmd); err != nil {
				return nil, err
			}

		case "codex":
			cfg := codex.GenerateConfig(p, opts.GatewayURL, hookCmd)
			dest := filepath.Join(opts.WorkDir, ".codex", "scainer-config.toml")
			if err := res.write(dest, []byte(cfg)); err != nil {
				return nil, err
			}
			res.Notes = append(res.Notes, "Codex: merge "+dest+" into ~/.codex/config.toml (project-level provider keys are ignored by Codex).")

		default:
			return nil, fmt.Errorf("init: unsupported agent %q (want cursor, claude, or codex)", raw)
		}
	}

	return res, nil
}

// initClaude merges the scainer settings into .claude/settings.local.json and
// notes anything in the user's own settings that limits or outlasts them.
func (r *InitResult) initClaude(p *policy.Policy, opts InitOptions, hookCmd string) error {
	full := claudecode.GenerateSettings(p, opts.GatewayURL, hookCmd)
	gen := full
	if p.Mode == policy.ModeDryRun {
		gen.Env, gen.Permissions = nil, nil
	}

	dest := filepath.Join(opts.WorkDir, ".claude", "settings.local.json")
	merged, err := r.merge(dest, func(existing []byte) ([]byte, error) {
		return claudecode.MergeSettings(existing, gen)
	})
	if err != nil {
		return err
	}

	var now struct {
		Env struct {
			BaseURL string `json:"ANTHROPIC_BASE_URL"`
		} `json:"env"`
		Permissions     claudecode.Permissions `json:"permissions"`
		DisableAllHooks bool                   `json:"disableAllHooks"`
	}
	if err := json.Unmarshal(merged, &now); err != nil {
		return fmt.Errorf("init: %s: %w", dest, err)
	}
	if now.DisableAllHooks {
		r.Notes = append(r.Notes, "Claude Code: "+dest+" sets disableAllHooks, so the scainer hooks will not run until you remove it.")
	}
	if p.Mode == policy.ModeDryRun {
		r.Notes = append(r.Notes, "Claude Code: dry-run only adds audit hooks. After setting mode: enforce in the policy, run `scainer init` again to add file-read blocks and gateway routing.")
		// Earlier versions added these in dry-run too. They cannot be told
		// apart from the user's own entries, so report them, don't remove them.
		if now.Env.BaseURL == opts.GatewayURL {
			r.Notes = append(r.Notes, "Claude Code: "+dest+" already routes Claude through "+opts.GatewayURL+". Remove env.ANTHROPIC_BASE_URL if you did not intend this for the pilot.")
		}
		if full.Permissions != nil && slices.ContainsFunc(full.Permissions.Deny, func(rule string) bool {
			return slices.Contains(now.Permissions.Deny, rule)
		}) {
			r.Notes = append(r.Notes, "Claude Code: "+dest+" already blocks reads of some blocked_paths. Remove those permissions.deny rules if you did not intend this for the pilot.")
		}
	} else if now.Env.BaseURL != opts.GatewayURL {
		r.Notes = append(r.Notes, "Claude Code: kept your existing ANTHROPIC_BASE_URL, so traffic does NOT go through the scainer gateway. Set it to "+opts.GatewayURL+" to route it.")
	}
	return nil
}

// merge rewrites path with the result of fn, which gets the current contents
// (nil if there is no file), and returns the new contents.
func (r *InitResult) merge(path string, fn func([]byte) ([]byte, error)) ([]byte, error) {
	existing, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("init: %w", err)
	}
	merged, err := fn(existing)
	if err != nil {
		return nil, fmt.Errorf("init: %s left unchanged: %w", path, err)
	}
	return merged, r.write(path, merged)
}

// write stores data at path and records the outcome. An existing file with
// different contents is backed up first; an identical one is left alone.
func (r *InitResult) write(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	existing, err := os.ReadFile(path)
	switch {
	case err == nil && bytes.Equal(existing, data):
		r.UnchangedFiles = append(r.UnchangedFiles, path)
		return nil
	case err == nil:
		bak, err := backup(path, existing)
		if err != nil {
			return fmt.Errorf("backup %s: %w", path, err)
		}
		r.BackedUpFiles = append(r.BackedUpFiles, bak)
	case !os.IsNotExist(err):
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	r.WrittenFiles = append(r.WrittenFiles, path)
	return nil
}

// backup saves data as path.bak, or path.bak.1, path.bak.2 and so on when
// earlier backups exist. A backup that already holds data is reused.
func backup(path string, data []byte) (string, error) {
	for i := 0; ; i++ {
		bak := path + ".bak"
		if i > 0 {
			bak = fmt.Sprintf("%s.bak.%d", path, i)
		}
		f, err := os.OpenFile(bak, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if os.IsExist(err) {
			if old, err := os.ReadFile(bak); err == nil && bytes.Equal(old, data) {
				return bak, nil
			}
			continue
		}
		if err != nil {
			return "", err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return "", err
		}
		return bak, f.Close()
	}
}

func shellQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`!*?[]{}()<>|&;#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
