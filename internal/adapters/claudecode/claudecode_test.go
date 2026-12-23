package claudecode

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/policy"
)

func setup(t *testing.T, yaml string) (*policy.Policy, *engine.Engine) {
	t.Helper()
	p, err := policy.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, e
}

func runHook(t *testing.T, e *engine.Engine, payload string) (int, string) {
	t.Helper()
	var stderr bytes.Buffer
	code := RunHook(strings.NewReader(payload), &stderr, e, audit.NewWriter(&bytes.Buffer{}), "claude-code")
	return code, stderr.String()
}

func TestHookBlocksSecretInPrompt(t *testing.T) {
	_, e := setup(t, "version: 1\n")
	secret := "ghp_" + strings.Repeat("c", 36)
	code, msg := runHook(t, e, `{"hook_event_name":"UserPromptSubmit","prompt":"use `+secret+`"}`)
	if code != ExitBlock {
		t.Fatalf("want exit 2, got %d", code)
	}
	if strings.Contains(msg, secret) {
		t.Fatal("secret echoed in hook message")
	}
}

func TestHookBlocksSecretInToolInput(t *testing.T) {
	_, e := setup(t, "version: 1\n")
	secret := "ghp_" + strings.Repeat("d", 36)
	code, _ := runHook(t, e, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"curl -H 'x: `+secret+`'"}}`)
	if code != ExitBlock {
		t.Fatalf("want exit 2, got %d", code)
	}
}

func TestHookRedactActionBlocks(t *testing.T) {
	_, e := setup(t, "version: 1\nrules:\n  - {id: c, type: keywords, keywords: [Acme], action: redact}\n")
	code, _ := runHook(t, e, `{"hook_event_name":"UserPromptSubmit","prompt":"about Acme"}`)
	if code != ExitBlock {
		t.Fatalf("hooks cannot rewrite, redact must block; got %d", code)
	}
}

func TestHookCleanAndUnknownEvent(t *testing.T) {
	_, e := setup(t, "version: 1\n")
	if code, _ := runHook(t, e, `{"hook_event_name":"UserPromptSubmit","prompt":"hi"}`); code != ExitOK {
		t.Fatalf("clean prompt: got %d", code)
	}
	if code, _ := runHook(t, e, `{"hook_event_name":"Stop"}`); code != ExitOK {
		t.Fatalf("unhandled event: got %d", code)
	}
}

func TestHookFailsClosedOnBadInput(t *testing.T) {
	_, e := setup(t, "version: 1\n")
	if code, _ := runHook(t, e, `not json`); code != ExitBlock {
		t.Fatalf("want fail closed, got %d", code)
	}
}

func TestHookDryRunAllows(t *testing.T) {
	_, e := setup(t, "version: 1\nmode: dry-run\n")
	secret := "ghp_" + strings.Repeat("e", 36)
	if code, _ := runHook(t, e, `{"hook_event_name":"UserPromptSubmit","prompt":"`+secret+`"}`); code != ExitOK {
		t.Fatalf("dry-run must not block, got %d", code)
	}
}

func TestGenerateSettings(t *testing.T) {
	p, _ := setup(t, "version: 1\nblocked_paths: ['.env', '**/*.pem', 'secrets/**']\n")
	s := GenerateSettings(p, "http://127.0.0.1:8787", "scainer hook claude")
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, want := range []string{
		`"ANTHROPIC_BASE_URL":"http://127.0.0.1:8787"`,
		`"Read(./.env)"`, `"Read(**/*.pem)"`, `"Read(./secrets/**)"`,
		`"UserPromptSubmit"`, `"PreToolUse"`,
		`"scainer hook claude || exit 2"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("settings missing %s\n%s", want, out)
		}
	}
}

func TestFailClosedExitCodes(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no POSIX shell")
	}
	enforce := &policy.Policy{Mode: policy.ModeEnforce}
	for command, want := range map[string]int{
		"exit 0 | cat":                       0,
		"sh -c 'exit 2'":                     2,
		"sh -c 'exit 1'":                     2,
		"/no/such/scainer hook claude":       2,
		"'/no such dir/scainer' hook claude": 2,
	} {
		cmd := exec.Command(sh, "-c", FailClosed(enforce, command)) //nolint:gosec // fixed test commands
		_ = cmd.Run()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Errorf("%s: exit %d, want %d", command, got, want)
		}
	}
}

func TestFailClosedLeavesDryRunAlone(t *testing.T) {
	const command = "scainer hook claude"
	if got := FailClosed(&policy.Policy{Mode: policy.ModeDryRun}, command); got != command {
		t.Fatalf("dry-run hook can block: %q", got)
	}
}
