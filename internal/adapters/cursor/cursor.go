// Package cursor adapts the policy to Cursor hooks.
//
// Schema source: Cursor hooks documentation (cursor.com/docs/hooks), read
// 2026-11-26. Documented facts used here:
//   - hooks.json has "version": 1 and "hooks": {event: [{command, failClosed}]}.
//   - Hooks read JSON on stdin. Permission hooks reply {"permission": "allow"|"deny"}.
//     beforeSubmitPrompt replies {"continue": bool}. Exit code 2 also denies.
//   - Crash, timeout, or non-zero exit fails OPEN unless failClosed is true.
//   - beforeSubmitPrompt cannot rewrite the prompt, only allow or block.
//
// Not documented, so not claimed: cursor-agent CLI hook coverage beyond
// workspaceOpen, and whether users can disable enterprise or team hooks.
package cursor

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/pathmatch"
	"scainer/internal/policy"
)

const (
	ExitOK    = 0
	ExitBlock = 2 // documented as equivalent to permission "deny"

	maxInput = 32 << 20 // beforeReadFile sends file content
)

// Events scainer hooks into. These are the points where content leaves the
// machine toward the model: prompts, file reads, shell commands, MCP calls.
var Events = []string{
	"beforeSubmitPrompt",
	"beforeReadFile",
	"beforeShellExecution",
	"beforeMCPExecution",
	"beforeTabFileRead", // Tab sends the whole file to the model (observed in lab, U8)
	"preToolUse",        // generated with a Write|Delete matcher: self-protection for file tools
}

// preToolUseMatcher limits preToolUse to file-modifying tools. Shell and MCP
// already have their own hooks; matching them here would scan twice.
const preToolUseMatcher = "Write|Delete"

type input struct {
	HookEventName  string          `json:"hook_event_name"`
	ToolName       string          `json:"tool_name"`
	Prompt         string          `json:"prompt"`
	FilePath       string          `json:"file_path"`
	Content        string          `json:"content"`
	Command        string          `json:"command"`
	ToolInput      json.RawMessage `json:"tool_input"`
	WorkspaceRoots []string        `json:"workspace_roots"`
}

type output struct {
	Continue     *bool  `json:"continue,omitempty"`
	Permission   string `json:"permission,omitempty"`
	UserMessage  string `json:"user_message,omitempty"`
	AgentMessage string `json:"agent_message,omitempty"`
}

func boolPtr(b bool) *bool { return &b }

// RunHook handles one Cursor hook invocation. Hooks cannot rewrite content,
// so a "redact" action is enforced as a deny. It fails closed on malformed
// input. Matched values are never written to out, stderr, or the audit log.
func RunHook(in io.Reader, out, stderr io.Writer, eng *engine.Engine, blockedPaths []string, log *audit.Logger) int {
	paths, err := pathmatch.Compile(blockedPaths)
	if err != nil {
		fmt.Fprintln(stderr, "scainer: bad blocked_paths pattern; blocking (fail closed)")
		writeJSON(out, denyAll("scainer: invalid blocked_paths pattern"))
		return ExitBlock
	}

	var hi input
	if err := json.NewDecoder(io.LimitReader(in, maxInput)).Decode(&hi); err != nil {
		fmt.Fprintln(stderr, "scainer: could not read hook input; blocking (fail closed)")
		writeJSON(out, denyAll("scainer: could not read hook input"))
		return ExitBlock
	}

	var text string
	var pathHit, tool bool
	switch hi.HookEventName {
	case "beforeSubmitPrompt":
		text = hi.Prompt
	case "beforeReadFile", "beforeTabFileRead":
		pathHit = paths.Match(hi.FilePath, hi.WorkspaceRoots)
		text = hi.Content
	case "beforeShellExecution":
		text, tool = hi.Command, true
	case "beforeMCPExecution", "preToolUse":
		text, tool = rawText(hi.ToolInput), true
	default:
		writeJSON(out, output{}) // event we do not handle
		return ExitOK
	}

	var res engine.Result
	if tool {
		res = eng.ScanTool(text) // adds self-protection
	} else {
		res = eng.Scan(text)
	}
	ruleIDs := res.RuleIDs()
	matches := len(res.Matches)
	action := res.Action
	if pathHit {
		ruleIDs = append(ruleIDs, "blocked_paths")
		matches++
		action = policy.ActionBlock
	}
	if matches == 0 {
		writeJSON(out, allow(hi.HookEventName))
		return ExitOK
	}

	deny := pathHit || action == policy.ActionBlock || action == policy.ActionRedact
	outcome := "allowed"
	switch {
	case !res.Enforced:
		outcome = "dry-run"
	case deny:
		outcome = "blocked"
	}
	log.Log(audit.Event{
		Surface: "hook", Agent: "cursor", Path: hi.HookEventName,
		Action: action, Enforced: res.Enforced, Outcome: outcome,
		RuleIDs: ruleIDs, Matches: matches,
	})

	if outcome != "blocked" {
		writeJSON(out, allow(hi.HookEventName))
		return ExitOK
	}

	userMsg := "Blocked by scainer policy (rules: " + strings.Join(ruleIDs, ", ") + "). Remove the sensitive content and retry."
	agentMsg := "scainer policy blocked this action (rules: " + strings.Join(ruleIDs, ", ") + "). Do not retry with the same content."
	writeJSON(out, denyFor(hi.HookEventName, userMsg, agentMsg))
	return ExitOK
}

func allow(event string) output {
	if event == "beforeSubmitPrompt" {
		return output{Continue: boolPtr(true)}
	}
	return output{Permission: "allow"}
}

func denyFor(event, userMsg, agentMsg string) output {
	switch event {
	case "beforeSubmitPrompt":
		return output{Continue: boolPtr(false), UserMessage: userMsg}
	case "beforeTabFileRead":
		return output{Permission: "deny"} // docs list permission as the only output
	}
	return output{Permission: "deny", UserMessage: userMsg, AgentMessage: agentMsg}
}

// denyAll sets both styles because the event is unknown (input unreadable).
func denyAll(msg string) output {
	return output{Continue: boolPtr(false), Permission: "deny", UserMessage: msg, AgentMessage: msg}
}

func writeJSON(w io.Writer, v output) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = w.Write(append(b, '\n'))
}

// rawText returns tool_input as text. Cursor documents it as a JSON string;
// accept an object too.
func rawText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return string(raw)
}

// HooksFile is a Cursor hooks.json document.
type HooksFile struct {
	Version int                  `json:"version"`
	Hooks   map[string][]HookDef `json:"hooks"`
}

type HookDef struct {
	Command    string `json:"command"`
	FailClosed bool   `json:"failClosed"`
	Matcher    string `json:"matcher,omitempty"`
}

// GenerateHooks returns a hooks.json that runs hookCommand for every event in
// Events, failing closed. Note: team (dashboard) hooks take no failClosed or
// matcher options per the docs, so use the file-based scopes for fail-closed.
//
// Deploy locations (verify against current docs):
//
//	enterprise macOS:  /Library/Application Support/Cursor/hooks.json
//	enterprise Linux:  /etc/cursor/hooks.json
//	enterprise Windows: C:\ProgramData\Cursor\hooks.json
//	user: ~/.cursor/hooks.json    project: <repo>/.cursor/hooks.json
func GenerateHooks(hookCommand string) HooksFile {
	h := HooksFile{Version: 1, Hooks: map[string][]HookDef{}}
	for _, e := range Events {
		def := HookDef{Command: hookCommand, FailClosed: true}
		if e == "preToolUse" {
			def.Matcher = preToolUseMatcher
		}
		h.Hooks[e] = []HookDef{def}
	}
	return h
}
