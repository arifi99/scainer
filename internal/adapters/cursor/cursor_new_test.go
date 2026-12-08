package cursor

import (
	"strings"
	"testing"
)

func TestTabReadBlocksSecretInContent(t *testing.T) {
	e := setup(t, "version: 1\n")
	secret := fakeToken("g")
	payload := `{"hook_event_name":"beforeTabFileRead","file_path":"/w/p/a.py","content":"T = \"` + secret + `\"","workspace_roots":["/w/p"]}`
	code, r, aud := run(t, e, payload)
	if code != ExitOK || r.Permission != "deny" {
		t.Fatalf("want deny, got code=%d reply=%+v", code, r)
	}
	if r.UserMessage != "" || r.AgentMessage != "" || r.Continue != nil {
		t.Fatalf("Tab replies must carry permission only: %+v", r)
	}
	if strings.Contains(aud, secret) {
		t.Fatal("secret leaked into audit log")
	}
}

func TestTabReadBlockedPathAndClean(t *testing.T) {
	e := setup(t, "version: 1\n")
	_, r, _ := run(t, e, `{"hook_event_name":"beforeTabFileRead","file_path":"/w/p/.env","content":"A=1","workspace_roots":["/w/p"]}`)
	if r.Permission != "deny" {
		t.Fatalf("blocked path: want deny, got %+v", r)
	}
	_, r, _ = run(t, e, `{"hook_event_name":"beforeTabFileRead","file_path":"/w/p/a.py","content":"def f(): pass","workspace_roots":["/w/p"]}`)
	if r.Permission != "allow" {
		t.Fatalf("clean: want allow, got %+v", r)
	}
}

func TestSelfProtectionShellAndFileTools(t *testing.T) {
	e := setup(t, "version: 1\n")
	_, r, _ := run(t, e, `{"hook_event_name":"beforeShellExecution","command":"rm .cursor/hooks.json","cwd":"/w"}`)
	if r.Permission != "deny" {
		t.Fatalf("shell rm hooks.json: want deny, got %+v", r)
	}
	// File tool input shape is unverified; the scan covers the whole tool_input.
	_, r, _ = run(t, e, `{"hook_event_name":"preToolUse","tool_name":"Delete","tool_input":{"file_path":"/w/p/.cursor/hooks.json"}}`)
	if r.Permission != "deny" {
		t.Fatalf("preToolUse Delete: want deny, got %+v", r)
	}
	_, r, _ = run(t, e, `{"hook_event_name":"preToolUse","tool_name":"Write","tool_input":"{\"path\":\"/w/p/.claude/settings.json\",\"contents\":\"{}\"}"}`)
	if r.Permission != "deny" {
		t.Fatalf("preToolUse Write (string input): want deny, got %+v", r)
	}
	_, r, _ = run(t, e, `{"hook_event_name":"preToolUse","tool_name":"Write","tool_input":{"file_path":"/w/p/src/main.go"}}`)
	if r.Permission != "allow" {
		t.Fatalf("ordinary write: want allow, got %+v", r)
	}
}

func TestPromptMentioningHooksIsAllowed(t *testing.T) {
	e := setup(t, "version: 1\n")
	_, r, _ := run(t, e, `{"hook_event_name":"beforeSubmitPrompt","prompt":"explain how .cursor/hooks.json works"}`)
	if r.Continue == nil || !*r.Continue {
		t.Fatalf("a prompt that only mentions the file must pass, got %+v", r)
	}
}

func TestSelfProtectionDryRunAllows(t *testing.T) {
	e := setup(t, "version: 1\nmode: dry-run\n")
	_, r, aud := run(t, e, `{"hook_event_name":"beforeShellExecution","command":"rm .cursor/hooks.json"}`)
	if r.Permission != "allow" || !strings.Contains(aud, `"outcome":"dry-run"`) {
		t.Fatalf("dry-run: reply=%+v audit=%s", r, aud)
	}
}

func TestGenerateHooksIncludesTabAndPreToolUse(t *testing.T) {
	h := GenerateHooks("scainer hook cursor")
	if len(h.Hooks["beforeTabFileRead"]) != 1 {
		t.Fatal("missing beforeTabFileRead")
	}
	pre := h.Hooks["preToolUse"]
	if len(pre) != 1 || pre[0].Matcher != "Write|Delete" || !pre[0].FailClosed {
		t.Fatalf("preToolUse = %+v", pre)
	}
	if h.Hooks["beforeShellExecution"][0].Matcher != "" {
		t.Fatal("only preToolUse should carry a matcher")
	}
}
