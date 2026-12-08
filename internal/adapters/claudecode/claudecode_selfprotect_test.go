package claudecode

import "testing"

func TestHookSelfProtectionOnToolsNotPrompts(t *testing.T) {
	_, e := setup(t, "version: 1\n")

	code, _ := runHook(t, e, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm .claude/settings.json"}}`)
	if code != ExitBlock {
		t.Fatalf("Bash rm settings: want exit 2, got %d", code)
	}
	code, _ = runHook(t, e, `{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":"/p/.claude/settings.local.json"}}`)
	if code != ExitBlock {
		t.Fatalf("Edit settings: want exit 2, got %d", code)
	}
	code, _ = runHook(t, e, `{"hook_event_name":"UserPromptSubmit","prompt":"what does .claude/settings.json do?"}`)
	if code != ExitOK {
		t.Fatalf("prompt mention must pass, got %d", code)
	}
	code, _ = runHook(t, e, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`)
	if code != ExitOK {
		t.Fatalf("ordinary tool call must pass, got %d", code)
	}
}
