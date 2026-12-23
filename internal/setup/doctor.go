package setup

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"scainer/internal/adapters/claudecode"
	"scainer/internal/adapters/cursor"
	"scainer/internal/policy"
)

const (
	StatusPass = "pass"
	StatusWarn = "warn"
	StatusFail = "fail"
)

// Check is a single diagnostic result from RunDoctor.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// DoctorReport holds all diagnostic checks.
type DoctorReport struct {
	Checks []Check `json:"checks"`
}

// HasFailures reports whether any check failed.
func (r DoctorReport) HasFailures() bool {
	for _, c := range r.Checks {
		if c.Status == StatusFail {
			return true
		}
	}
	return false
}

// FormatText writes a human-readable summary of the diagnostic checks.
func (r DoctorReport) FormatText(w io.Writer) {
	for _, c := range r.Checks {
		tag := "[PASS]"
		switch c.Status {
		case StatusWarn:
			tag = "[WARN]"
		case StatusFail:
			tag = "[FAIL]"
		}
		fmt.Fprintf(w, "%-6s %-16s %s\n", tag, c.Name, c.Detail)
	}
}

// DoctorOptions configures RunDoctor.
type DoctorOptions struct {
	WorkDir    string
	PolicyPath string
	HomeDir    string
	GatewayURL string // optional override for /healthz probe
}

// RunDoctor verifies policy validity, agent hook integrity, gateway health,
// and audit log writability.
func RunDoctor(opts DoctorOptions) DoctorReport {
	if opts.WorkDir == "" {
		opts.WorkDir = "."
	}
	if opts.PolicyPath == "" {
		opts.PolicyPath = "policy.yaml"
	}
	if opts.HomeDir == "" {
		opts.HomeDir, _ = os.UserHomeDir()
	}

	polPath := opts.PolicyPath
	if !filepath.IsAbs(polPath) {
		polPath = filepath.Join(opts.WorkDir, polPath)
	}

	var report DoctorReport
	p, err := policy.Load(polPath)
	if err != nil {
		report.Checks = append(report.Checks, Check{
			Name:   "policy",
			Status: StatusFail,
			Detail: err.Error(),
		})
	} else {
		status := StatusPass
		note := fmt.Sprintf("valid (mode=%s, builtin_secrets=%s, builtin_pii=%s, self_protection=%s, rules=%d)",
			p.Mode, p.BuiltinSecrets, p.BuiltinPII, p.SelfProtection, len(p.Rules))
		if p.Mode == policy.ModeDryRun {
			status = StatusWarn
			note += " — dry-run does not block or redact"
		} else if p.SelfProtection == "off" {
			status = StatusWarn
			note += " — self_protection is off"
		}
		report.Checks = append(report.Checks, Check{
			Name:   "policy",
			Status: status,
			Detail: note,
		})
	}

	report.Checks = append(report.Checks, checkCursorHooks(opts.WorkDir))
	report.Checks = append(report.Checks, checkClaudeSettings(opts.WorkDir, p))
	report.Checks = append(report.Checks, checkCodexConfig(opts.WorkDir, opts.HomeDir, p))
	report.Checks = append(report.Checks, checkGatewayHealth(p, opts.GatewayURL))
	report.Checks = append(report.Checks, checkAuditLog(opts.WorkDir, p))

	return report
}

// checkCursorHooks looks for the `hook cursor` subcommand rather than the word
// "scainer", which can also appear in the paths of the user's own hooks.
func checkCursorHooks(workDir string) Check {
	path := filepath.Join(workDir, ".cursor", "hooks.json")
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Check{Name: "cursor-hooks", Status: StatusWarn, Detail: path + " not found"}
		}
		return Check{Name: "cursor-hooks", Status: StatusFail, Detail: err.Error()}
	}

	var cfg cursor.HooksFile
	if err := json.Unmarshal(b, &cfg); err != nil {
		return Check{Name: "cursor-hooks", Status: StatusFail, Detail: "invalid JSON in " + path + ": " + err.Error()}
	}
	if cfg.Version != 1 {
		return Check{Name: "cursor-hooks", Status: StatusFail, Detail: fmt.Sprintf("%s has version %d (want 1)", path, cfg.Version)}
	}

	var missing []string
	var failOpen []string
	for _, ev := range cursor.Events {
		entries := cfg.Hooks[ev]
		hasScainer := false
		for _, e := range entries {
			if strings.Contains(e.Command, "hook cursor") {
				hasScainer = true
				if !e.FailClosed {
					failOpen = append(failOpen, ev)
				}
			}
		}
		if !hasScainer {
			missing = append(missing, ev)
		}
	}
	if len(failOpen) > 0 {
		return Check{
			Name:   "cursor-hooks",
			Status: StatusFail,
			Detail: "failClosed is false for Cursor hook(s): " + strings.Join(failOpen, ", "),
		}
	}
	if len(missing) > 0 {
		return Check{
			Name:   "cursor-hooks",
			Status: StatusFail,
			Detail: "missing scainer hook(s): " + strings.Join(missing, ", "),
		}
	}
	return Check{Name: "cursor-hooks", Status: StatusPass, Detail: fmt.Sprintf("all %d events configured with failClosed=true", len(cursor.Events))}
}

func checkClaudeSettings(workDir string, p *policy.Policy) Check {
	candidates := []string{
		filepath.Join(workDir, ".claude", "settings.local.json"),
		filepath.Join(workDir, ".claude", "settings.json"),
	}
	var foundPath string
	var data []byte
	for _, c := range candidates {
		if b, err := os.ReadFile(c); err == nil {
			foundPath = c
			data = b
			break
		}
	}
	if foundPath == "" {
		return Check{Name: "claude-settings", Status: StatusWarn, Detail: "no .claude/settings*.json found"}
	}

	var s claudecode.Settings
	if err := json.Unmarshal(data, &s); err != nil {
		return Check{Name: "claude-settings", Status: StatusFail, Detail: "invalid JSON in " + foundPath + ": " + err.Error()}
	}

	hasEvent := func(ev string) bool {
		for _, h := range s.Hooks[ev] {
			for _, cmd := range h.Hooks {
				if strings.Contains(cmd.Command, "hook claude") {
					return true
				}
			}
		}
		return false
	}

	for _, groups := range s.Hooks {
		for _, h := range groups {
			for _, cmd := range h.Hooks {
				if failsOpen(p, cmd.Command, "claude") {
					return Check{Name: "claude-settings", Status: StatusWarn, Detail: foundPath + ": hooks allow everything if the scainer binary is missing; " + failOpenFix}
				}
			}
		}
	}

	hasPrompt := hasEvent("UserPromptSubmit")
	hasTool := hasEvent("PreToolUse")
	if hasPrompt && hasTool {
		return Check{Name: "claude-settings", Status: StatusPass, Detail: foundPath + " has UserPromptSubmit and PreToolUse hooks"}
	}
	return Check{Name: "claude-settings", Status: StatusWarn, Detail: foundPath + " is missing UserPromptSubmit or PreToolUse scainer hook"}
}

const failOpenFix = "append `|| exit 2` to the hook command"

// failsOpen reports whether config text runs a scainer hook for agent without
// the claudecode.FailClosed suffix, as configs do that were generated in
// dry-run mode or by older versions. It only matters in enforce mode.
func failsOpen(p *policy.Policy, text, agent string) bool {
	if p == nil || p.Mode == policy.ModeDryRun {
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "scainer") && strings.Contains(line, " hook "+agent+" ") && !strings.Contains(line, "|| exit 2") {
			return true
		}
	}
	return false
}

func checkCodexConfig(workDir, homeDir string, p *policy.Policy) Check {
	candidates := []string{
		filepath.Join(workDir, ".codex", "scainer-config.toml"),
	}
	if homeDir != "" {
		candidates = append(candidates, filepath.Join(homeDir, ".codex", "config.toml"))
	}
	for _, c := range candidates {
		if b, err := os.ReadFile(c); err == nil {
			if strings.Contains(string(b), "scainer hook codex") {
				if failsOpen(p, string(b), "codex") {
					return Check{Name: "codex-config", Status: StatusWarn, Detail: c + ": hooks allow everything if the scainer binary is missing; " + failOpenFix}
				}
				return Check{Name: "codex-config", Status: StatusPass, Detail: c + " contains scainer hook"}
			}
			return Check{Name: "codex-config", Status: StatusWarn, Detail: c + " does not reference `scainer hook codex`"}
		}
	}
	return Check{Name: "codex-config", Status: StatusWarn, Detail: "no Codex scainer config found"}
}

func checkGatewayHealth(p *policy.Policy, overrideURL string) Check {
	if p == nil || len(p.Gateway.Routes) == 0 {
		return Check{Name: "gateway", Status: StatusWarn, Detail: "no gateway.routes configured"}
	}
	base := strings.TrimRight(overrideURL, "/")
	if base == "" {
		addr := p.Gateway.Listen
		if strings.HasPrefix(addr, ":") {
			addr = "127.0.0.1" + addr
		}
		base = "http://" + addr
	}
	client := &http.Client{Timeout: 1 * time.Second}
	resp, err := client.Get(base + "/healthz")
	if err != nil {
		return Check{Name: "gateway", Status: StatusWarn, Detail: fmt.Sprintf("%s/healthz unreachable (start with `scainer serve`)", base)}
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return Check{Name: "gateway", Status: StatusPass, Detail: base + "/healthz is healthy"}
	}
	return Check{Name: "gateway", Status: StatusWarn, Detail: fmt.Sprintf("%s/healthz returned HTTP %d", base, resp.StatusCode)}
}

func checkAuditLog(workDir string, p *policy.Policy) Check {
	if p == nil {
		return Check{Name: "audit-log", Status: StatusWarn, Detail: "skipped (policy not loaded)"}
	}
	if p.Audit.Path == "" {
		return Check{Name: "audit-log", Status: StatusPass, Detail: "stderr"}
	}
	ap := p.Audit.Path
	if !filepath.IsAbs(ap) {
		ap = filepath.Join(workDir, ap)
	}
	dir := filepath.Dir(ap)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return Check{Name: "audit-log", Status: StatusFail, Detail: "audit log directory does not exist: " + dir}
	}
	return Check{Name: "audit-log", Status: StatusPass, Detail: ap}
}
