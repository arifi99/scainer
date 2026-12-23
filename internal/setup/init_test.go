package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"scainer/internal/policy"
)

const userSettings = `{
  "model": "opus",
  "bigNumber": 12345678901234567890,
  "env": {"FOO": "a && b <c>"},
  "permissions": {"allow": ["Bash(ls)"], "deny": ["Read(./private/**)"], "defaultMode": "plan"},
  "hooks": {
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "my-scainer-wrapper.sh", "timeout": 5}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "notify"}]}]
  }
}`

func initClaude(t *testing.T, dir string, change func(*InitOptions)) *InitResult {
	t.Helper()
	opts := InitOptions{WorkDir: dir, Agents: []string{"claude"}}
	if change != nil {
		change(&opts)
	}
	res, err := RunInit(opts)
	if err != nil {
		t.Fatalf("RunInit: %v", err)
	}
	return res
}

func enforce(o *InitOptions) { o.Mode = policy.ModeEnforce }

func settingsPath(dir string) string {
	return filepath.Join(dir, ".claude", "settings.local.json")
}

func writeSettings(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath(dir), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func parse(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, s)
	}
	return m
}

// assertContains fails unless every value in want is still in got. Arrays in
// got may have extra elements after the original ones.
func assertContains(t *testing.T, path string, want, got any) {
	t.Helper()
	switch w := want.(type) {
	case map[string]any:
		g, _ := got.(map[string]any)
		for k, v := range w {
			assertContains(t, path+"."+k, v, g[k])
		}
	case []any:
		g, _ := got.([]any)
		if len(g) < len(w) {
			t.Fatalf("%s: lost entries: want %v, got %v", path, w, g)
		}
		for i := range w {
			assertContains(t, path, w[i], g[i])
		}
	default:
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("%s: want %v, got %v", path, want, got)
		}
	}
}

func hasNote(res *InitResult, sub string) bool {
	return strings.Contains(strings.Join(res.Notes, "\n"), sub)
}

func TestInitClaudeKeepsExistingSettingsAcrossRuns(t *testing.T) {
	for _, mode := range []string{policy.ModeDryRun, policy.ModeEnforce} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			writeSettings(t, dir, userSettings)
			setMode := func(o *InitOptions) { o.Mode = mode }

			initClaude(t, dir, setMode)
			first := readFile(t, settingsPath(dir))
			assertContains(t, "settings", parse(t, userSettings), parse(t, first))
			for _, want := range []string{"12345678901234567890", "a && b <c>"} {
				if !strings.Contains(first, want) {
					t.Fatalf("%s not kept verbatim in:\n%s", want, first)
				}
			}
			if n := strings.Count(first, "scainer hook claude"); n != 2 {
				t.Fatalf("want 2 scainer hooks, got %d in:\n%s", n, first)
			}

			res := initClaude(t, dir, setMode)
			if got := readFile(t, settingsPath(dir)); got != first {
				t.Fatalf("second run changed the file:\n%s", got)
			}
			if len(res.WrittenFiles) != 0 || len(res.BackedUpFiles) != 0 || len(res.UnchangedFiles) != 1 {
				t.Fatalf("second run should be a no-op, got %+v", res)
			}
			if got := readFile(t, settingsPath(dir)+".bak"); got != userSettings {
				t.Fatalf("original backup lost: %s", got)
			}
		})
	}
}

func TestInitNeverOverwritesEarlierBackup(t *testing.T) {
	dir := t.TempDir()
	writeSettings(t, dir, userSettings)
	initClaude(t, dir, nil)

	// The user edits the file, dropping the hooks, and runs init again.
	edited := `{"model":"sonnet"}`
	writeSettings(t, dir, edited)
	res := initClaude(t, dir, nil)
	if len(res.BackedUpFiles) != 1 || !strings.HasSuffix(res.BackedUpFiles[0], ".bak.1") {
		t.Fatalf("want a .bak.1 backup, got %v", res.BackedUpFiles)
	}
	if got := readFile(t, settingsPath(dir)+".bak"); got != userSettings {
		t.Fatalf("first backup overwritten: %s", got)
	}
	if got := readFile(t, settingsPath(dir)+".bak.1"); got != edited {
		t.Fatalf("second backup wrong: %s", got)
	}

	// Restoring a version that is already backed up needs no new backup.
	writeSettings(t, dir, userSettings)
	res = initClaude(t, dir, nil)
	if len(res.BackedUpFiles) != 1 || !strings.HasSuffix(res.BackedUpFiles[0], ".bak") {
		t.Fatalf("want the existing backup reused, got %v", res.BackedUpFiles)
	}
}

const userHooks = `{
  "version": 1,
  "custom": true,
  "hooks": {
    "beforeShellExecution": [{"command": "./my-scainer-audit.sh && true", "timeout": 5, "matcher": "curl|wget"}],
    "preToolUse": [{"type": "prompt", "prompt": "Is this safe?"}],
    "stop": [{"command": "./notify.sh", "loop_limit": null}]
  }
}`

func hooksPath(dir string) string { return filepath.Join(dir, ".cursor", "hooks.json") }

func writeHooks(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(hooksPath(dir)), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hooksPath(dir), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func initCursor(t *testing.T, dir, bin string) *InitResult {
	t.Helper()
	res, err := RunInit(InitOptions{WorkDir: dir, Agents: []string{"cursor"}, BinPath: bin})
	if err != nil {
		t.Fatalf("RunInit: %v", err)
	}
	return res
}

func assertCursorHealthy(t *testing.T, dir string) {
	t.Helper()
	for _, c := range RunDoctor(DoctorOptions{WorkDir: dir, HomeDir: dir}).Checks {
		if c.Name == "cursor-hooks" && c.Status != StatusPass {
			t.Fatalf("doctor: %+v", c)
		}
	}
}

func TestInitCursorKeepsExistingHooksAcrossRuns(t *testing.T) {
	dir := t.TempDir()
	writeHooks(t, dir, userHooks)
	initCursor(t, dir, "scainer")
	first := readFile(t, hooksPath(dir))
	assertContains(t, "hooks", parse(t, userHooks), parse(t, first))
	assertCursorHealthy(t, dir)

	res := initCursor(t, dir, "scainer")
	if readFile(t, hooksPath(dir)) != first || len(res.UnchangedFiles) != 1 || len(res.BackedUpFiles) != 0 {
		t.Fatalf("second run should be a no-op, got %+v", res)
	}

	// A new binary path updates scainer's hooks without duplicating them.
	initCursor(t, dir, "/new/scainer")
	got := readFile(t, hooksPath(dir))
	if want := strings.ReplaceAll(first, `"scainer hook`, `"/new/scainer hook`); got != want {
		t.Fatalf("want only the binary path changed, got:\n%s", got)
	}
	if readFile(t, hooksPath(dir)+".bak") != userHooks {
		t.Fatal("original backup lost")
	}
}

func TestInitCursorRepairsOwnHooks(t *testing.T) {
	for name, edit := range map[string][2]string{
		"fail open": {`"failClosed": true`, `"failClosed": false`},
		"narrowed":  {`"matcher": "Write|Delete"`, `"matcher": "Write"`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			initCursor(t, dir, "scainer")
			good := readFile(t, hooksPath(dir))
			edited := strings.Replace(good, edit[0], edit[1], 1)
			if edited == good {
				t.Fatalf("edit had no effect on:\n%s", good)
			}
			writeHooks(t, dir, edited)
			initCursor(t, dir, "scainer")
			got := readFile(t, hooksPath(dir))
			if strings.Contains(got, `"failClosed": false`) || !strings.Contains(got, `"Write|Delete"`) {
				t.Fatalf("not repaired:\n%s", got)
			}
			assertCursorHealthy(t, dir)
		})
	}
}

func TestInitCursorLeavesUnreadableHooksAlone(t *testing.T) {
	for _, content := range []string{"{ // note\n}", `[]`, `{"version":2,"hooks":{}}`, `{"version":1,"hooks":{"preToolUse":{}}}`} {
		dir := t.TempDir()
		writeHooks(t, dir, content)
		_, err := RunInit(InitOptions{WorkDir: dir, Agents: []string{"cursor"}})
		if err == nil || !strings.Contains(err.Error(), "left unchanged") {
			t.Fatalf("%s: want an error, got %v", content, err)
		}
		if got := readFile(t, hooksPath(dir)); got != content {
			t.Fatalf("file modified: %s", got)
		}
	}
}

func TestInitClaudeDryRunOnlyAddsHooks(t *testing.T) {
	dir := t.TempDir()
	res := initClaude(t, dir, nil)
	got := parse(t, readFile(t, settingsPath(dir)))
	if len(got) != 1 || got["hooks"] == nil {
		t.Fatalf("dry-run must only add hooks, got %v", got)
	}
	if !hasNote(res, "run `scainer init` again") {
		t.Fatalf("missing next-step note: %v", res.Notes)
	}
}

func TestInitClaudeFollowsPolicyModeNotFlag(t *testing.T) {
	dir := t.TempDir()
	initClaude(t, dir, nil)

	// -mode only applies to a policy that init creates.
	res := initClaude(t, dir, enforce)
	if res.Mode != policy.ModeDryRun {
		t.Fatalf("want effective mode dry-run, got %q", res.Mode)
	}
	if strings.Contains(readFile(t, settingsPath(dir)), "ANTHROPIC_BASE_URL") {
		t.Fatal("dry-run policy must not route through the gateway")
	}

	pol := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(pol, []byte(strings.Replace(readFile(t, pol), "mode: dry-run", "mode: enforce", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	initClaude(t, dir, nil)
	got := readFile(t, settingsPath(dir))
	for _, want := range []string{`"ANTHROPIC_BASE_URL": "http://127.0.0.1:8787"`, "Read(./.env)"} {
		if !strings.Contains(got, want) {
			t.Fatalf("enforce should add %s, got:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "scainer hook claude"); n != 2 {
		t.Fatalf("hooks duplicated: %s", got)
	}
}

func TestInitClaudeDryRunReportsLeftoverEnforcement(t *testing.T) {
	dir := t.TempDir()
	settings := `{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:8787"},"permissions":{"deny":["Read(./.env)"]}}`
	writeSettings(t, dir, settings)
	res := initClaude(t, dir, nil)
	assertContains(t, "settings", parse(t, settings), parse(t, readFile(t, settingsPath(dir))))
	if !hasNote(res, "already routes") || !hasNote(res, "already blocks reads") {
		t.Fatalf("missing notes: %v", res.Notes)
	}
}

func TestInitClaudeEnforceKeepsCustomBaseURL(t *testing.T) {
	dir := t.TempDir()
	writeSettings(t, dir, `{"env":{"ANTHROPIC_BASE_URL":"https://proxy.example.com"},"disableAllHooks":true}`)
	res := initClaude(t, dir, enforce)
	if !strings.Contains(readFile(t, settingsPath(dir)), "https://proxy.example.com") {
		t.Fatal("custom base URL lost")
	}
	if !hasNote(res, "does NOT go through") || !hasNote(res, "disableAllHooks") {
		t.Fatalf("missing notes: %v", res.Notes)
	}
}

func TestInitClaudeUpdatesOwnHookInPlace(t *testing.T) {
	dir := t.TempDir()
	initClaude(t, dir, func(o *InitOptions) { o.BinPath = "/old dir/scainer" })
	initClaude(t, dir, func(o *InitOptions) { o.BinPath = "/new/scainer" })
	got := readFile(t, settingsPath(dir))
	if strings.Contains(got, "/old dir/") || strings.Count(got, "/new/scainer hook claude") != 2 {
		t.Fatalf("stale hook not replaced:\n%s", got)
	}
}

func TestInitClaudeNarrowedHookStillGetsCatchAll(t *testing.T) {
	for name, edit := range map[string][2]string{
		"matcher": {`"matcher": "*"`, `"matcher": "Bash"`},
		"if":      {`"type": "command"`, `"type": "command", "if": "Bash(rm *)"`},
		"async":   {`"type": "command"`, `"type": "command", "async": true`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			initClaude(t, dir, nil)
			narrowed := strings.Replace(readFile(t, settingsPath(dir)), edit[0], edit[1], 1)
			writeSettings(t, dir, narrowed)
			initClaude(t, dir, nil)
			got := readFile(t, settingsPath(dir))
			assertContains(t, "settings", parse(t, narrowed), parse(t, got))
			if n := strings.Count(got, "scainer hook claude"); n != 3 {
				t.Fatalf("want the narrowed hook plus full coverage, got %d hooks:\n%s", n, got)
			}
		})
	}
}

func TestInitClaudeLeavesUnreadableSettingsAlone(t *testing.T) {
	for name, content := range map[string]string{
		"comments":    "{\n  // my note\n  \"model\": \"opus\"\n}",
		"array":       `[]`,
		"hooks shape": `{"hooks":{"PreToolUse":"x"}}`,
		"env shape":   `{"env":["A=1"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeSettings(t, dir, content)
			_, err := RunInit(InitOptions{WorkDir: dir, Agents: []string{"claude"}, Mode: policy.ModeEnforce})
			if err == nil || !strings.Contains(err.Error(), "left unchanged") {
				t.Fatalf("want an error, got %v", err)
			}
			if got := readFile(t, settingsPath(dir)); got != content {
				t.Fatalf("file modified: %s", got)
			}
		})
	}
}

func TestInitClaudeEmptySettingsFile(t *testing.T) {
	for _, content := range []string{"", "\n", "null", "{}", `{"hooks":null,"env":null,"permissions":null}`} {
		dir := t.TempDir()
		writeSettings(t, dir, content)
		initClaude(t, dir, enforce)
		if !strings.Contains(readFile(t, settingsPath(dir)), "scainer hook claude") {
			t.Fatalf("hooks missing for %q", content)
		}
	}
}
