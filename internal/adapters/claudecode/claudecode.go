// Package claudecode adapts the policy to Claude Code: a hook runner and a
// generator for Claude Code managed settings.
//
// Verify hook and permission syntax against current Claude Code docs; the
// settings schema can change between releases.
package claudecode

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/policy"
)

// HookInput is the subset of the Claude Code hook payload we read.
type HookInput struct {
	HookEventName string          `json:"hook_event_name"`
	Prompt        string          `json:"prompt"`     // UserPromptSubmit
	ToolName      string          `json:"tool_name"`  // PreToolUse
	ToolInput     json.RawMessage `json:"tool_input"` // PreToolUse
}

// Exit codes understood by Claude Code hooks.
const (
	ExitOK    = 0
	ExitBlock = 2 // blocks the action; stderr is shown
)

// RunHook scans a hook payload read from in. Hooks cannot rewrite a prompt or
// tool input, so "redact" is enforced as a block here. It fails closed on
// malformed input. agent labels the audit event ("claude-code", "codex").
// The Codex payload shape is assumed to match; see the codex package.
func RunHook(in io.Reader, stderr io.Writer, eng *engine.Engine, log *audit.Logger, agent string) int {
	var hi HookInput
	if err := json.NewDecoder(io.LimitReader(in, 10<<20)).Decode(&hi); err != nil {
		fmt.Fprintln(stderr, "scainer: could not read hook input; blocking (fail closed)")
		return ExitBlock
	}

	var text string
	var tool bool
	switch hi.HookEventName {
	case "UserPromptSubmit":
		text = hi.Prompt
	case "PreToolUse":
		text = string(hi.ToolInput)
		tool = true
	default:
		return ExitOK // event we do not handle
	}

	var res engine.Result
	if tool {
		res = eng.ScanTool(text) // adds self-protection
	} else {
		res = eng.Scan(text)
	}
	if res.Clean() {
		return ExitOK
	}

	blocking := res.Action == policy.ActionBlock || res.Action == policy.ActionRedact
	outcome := "allowed"
	switch {
	case !res.Enforced:
		outcome = "dry-run"
	case blocking:
		outcome = "blocked"
	}
	log.Log(audit.Event{
		Surface: "hook", Agent: agent, Path: hi.HookEventName,
		Action: res.Action, Enforced: res.Enforced, Outcome: outcome,
		RuleIDs: res.RuleIDs(), Matches: len(res.Matches),
	})

	if outcome == "blocked" {
		fmt.Fprintf(stderr, "Blocked by scainer policy (rules: %s). Remove the sensitive content and retry.\n",
			strings.Join(res.RuleIDs(), ", "))
		return ExitBlock
	}
	return ExitOK
}

// Settings is a Claude Code settings.json fragment.
type Settings struct {
	Env         map[string]string `json:"env,omitempty"`
	Permissions *Permissions      `json:"permissions,omitempty"`
	Hooks       map[string][]Hook `json:"hooks"`
}

type Permissions struct {
	Deny []string `json:"deny"`
}

type Hook struct {
	Matcher string        `json:"matcher,omitempty"`
	Hooks   []HookCommand `json:"hooks"`
}

type HookCommand struct {
	Type    string `json:"type"`
	Command string `json:"command"`
}

// FailClosed makes a hook command block when it cannot run at all. Claude Code
// and Codex only block on exit code 2, so a missing or crashing scainer binary
// (exit 127, 126, ...) would otherwise let every prompt and tool call through.
// The syntax is valid in POSIX shells, cmd.exe, and PowerShell 7.
//
// In dry-run mode the command is returned unchanged: a pilot must never block.
func FailClosed(p *policy.Policy, command string) string {
	if p.Mode == policy.ModeDryRun {
		return command
	}
	return fmt.Sprintf("%s || exit %d", command, ExitBlock)
}

// GenerateSettings compiles the policy into Claude Code settings.
// gatewayURL may be empty to skip routing through the gateway. hookCommand is
// the full command Claude Code runs for hooks; it is wrapped with FailClosed.
func GenerateSettings(p *policy.Policy, gatewayURL, hookCommand string) Settings {
	hookCommand = FailClosed(p, hookCommand)
	s := Settings{
		Hooks: map[string][]Hook{
			"UserPromptSubmit": {{Hooks: []HookCommand{{Type: "command", Command: hookCommand}}}},
			"PreToolUse":       {{Matcher: "*", Hooks: []HookCommand{{Type: "command", Command: hookCommand}}}},
		},
	}
	if gatewayURL != "" {
		s.Env = map[string]string{"ANTHROPIC_BASE_URL": gatewayURL}
	}
	if len(p.BlockedPaths) > 0 {
		deny := make([]string, 0, len(p.BlockedPaths))
		for _, path := range p.BlockedPaths {
			deny = append(deny, "Read("+normalizePath(path)+")")
		}
		s.Permissions = &Permissions{Deny: deny}
	}
	return s
}

// normalizePath anchors bare relative patterns at the project root.
func normalizePath(p string) string {
	for _, prefix := range []string{"./", "/", "~", "**"} {
		if strings.HasPrefix(p, prefix) {
			return p
		}
	}
	return "./" + p
}
