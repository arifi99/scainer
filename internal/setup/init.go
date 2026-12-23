// Package setup implements zero-friction onboarding (`scainer init`) and
// self-diagnostics (`scainer doctor`).
package setup

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	DetectedAgents []string
	WrittenFiles   []string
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
// configurations for detected or explicitly requested agents, backing up any
// pre-existing config files to .bak.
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
			data, err := marshalIndented(cursor.GenerateHooks(hookCmd))
			if err != nil {
				return nil, err
			}
			dest := filepath.Join(opts.WorkDir, ".cursor", "hooks.json")
			backedUp, err := writeWithBackup(dest, data)
			if err != nil {
				return nil, err
			}
			res.WrittenFiles = append(res.WrittenFiles, dest)
			if backedUp {
				res.BackedUpFiles = append(res.BackedUpFiles, dest+".bak")
			}

		case "claude":
			data, err := marshalIndented(claudecode.GenerateSettings(p, opts.GatewayURL, hookCmd))
			if err != nil {
				return nil, err
			}
			dest := filepath.Join(opts.WorkDir, ".claude", "settings.local.json")
			backedUp, err := writeWithBackup(dest, data)
			if err != nil {
				return nil, err
			}
			res.WrittenFiles = append(res.WrittenFiles, dest)
			if backedUp {
				res.BackedUpFiles = append(res.BackedUpFiles, dest+".bak")
			}

		case "codex":
			cfg := codex.GenerateConfig(p, opts.GatewayURL, hookCmd)
			dest := filepath.Join(opts.WorkDir, ".codex", "scainer-config.toml")
			backedUp, err := writeWithBackup(dest, []byte(cfg))
			if err != nil {
				return nil, err
			}
			res.WrittenFiles = append(res.WrittenFiles, dest)
			if backedUp {
				res.BackedUpFiles = append(res.BackedUpFiles, dest+".bak")
			}
			res.Notes = append(res.Notes, "Codex: merge "+dest+" into ~/.codex/config.toml (project-level provider keys are ignored by Codex).")

		default:
			return nil, fmt.Errorf("init: unsupported agent %q (want cursor, claude, or codex)", raw)
		}
	}

	return res, nil
}

func marshalIndented(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func writeWithBackup(path string, data []byte) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return false, err
	}
	backedUp := false
	if existing, err := os.ReadFile(path); err == nil {
		if err := os.WriteFile(path+".bak", existing, 0o600); err != nil {
			return false, fmt.Errorf("backup %s: %w", path, err)
		}
		backedUp = true
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return backedUp, err
	}
	return backedUp, nil
}

func shellQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`!*?[]{}()<>|&;#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
