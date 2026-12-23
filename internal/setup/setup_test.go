package setup

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scainer/internal/adapters/cursor"
	"scainer/internal/policy"
)

func TestInitCreatesPolicyAndAgentConfigsWithBackup(t *testing.T) {
	dir := t.TempDir()

	// Pre-create .cursor/hooks.json so we verify .bak backup behavior.
	cursorDir := filepath.Join(dir, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origHooks := `{"version":1,"hooks":{"beforeSubmitPrompt":[]}}`
	if err := os.WriteFile(filepath.Join(cursorDir, "hooks.json"), []byte(origHooks), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := RunInit(InitOptions{
		WorkDir: dir,
		Mode:    policy.ModeDryRun,
		Agents:  []string{"cursor", "claude", "codex"},
	})
	if err != nil {
		t.Fatalf("RunInit failed: %v", err)
	}
	if !res.PolicyCreated {
		t.Fatal("expected PolicyCreated=true")
	}
	if len(res.BackedUpFiles) != 1 || !strings.HasSuffix(res.BackedUpFiles[0], "hooks.json.bak") {
		t.Fatalf("expected hooks.json.bak backup, got %v", res.BackedUpFiles)
	}
	bakData, err := os.ReadFile(res.BackedUpFiles[0])
	if err != nil || string(bakData) != origHooks {
		t.Fatalf("backup content mismatch: %q, err=%v", string(bakData), err)
	}

	for _, rel := range []string{
		"policy.yaml",
		filepath.Join(".cursor", "hooks.json"),
		filepath.Join(".claude", "settings.local.json"),
		filepath.Join(".codex", "scainer-config.toml"),
	} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			t.Fatalf("expected %s to exist: %v", rel, err)
		}
	}
}

func TestDoctorHealthyWorkspacePasses(t *testing.T) {
	dir := t.TempDir()
	_, err := RunInit(InitOptions{
		WorkDir: dir,
		Mode:    policy.ModeEnforce,
		Agents:  []string{"cursor", "claude", "codex"},
	})
	if err != nil {
		t.Fatal(err)
	}

	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok\n")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer gw.Close()

	report := RunDoctor(DoctorOptions{
		WorkDir:    dir,
		HomeDir:    dir,
		GatewayURL: gw.URL,
	})
	if report.HasFailures() {
		var buf strings.Builder
		report.FormatText(&buf)
		t.Fatalf("expected no failures, got:\n%s", buf.String())
	}

	wantPass := map[string]bool{
		"policy":          false,
		"cursor-hooks":    false,
		"claude-settings": false,
		"codex-config":    false,
		"gateway":         false,
		"audit-log":       false,
	}
	for _, c := range report.Checks {
		if _, ok := wantPass[c.Name]; ok && c.Status == StatusPass {
			wantPass[c.Name] = true
		}
	}
	for name, ok := range wantPass {
		if !ok {
			t.Fatalf("expected check %s to pass, report=%+v", name, report.Checks)
		}
	}
}

func TestDoctorDetectsTamperedFailOpenCursorHook(t *testing.T) {
	dir := t.TempDir()
	_, err := RunInit(InitOptions{
		WorkDir: dir,
		Mode:    policy.ModeEnforce,
		Agents:  []string{"cursor"},
	})
	if err != nil {
		t.Fatal(err)
	}

	hooksPath := filepath.Join(dir, ".cursor", "hooks.json")
	b, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg cursor.HooksFile
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	// Tamper one event to failClosed=false.
	ev := cfg.Hooks["beforeSubmitPrompt"]
	ev[0].FailClosed = false
	cfg.Hooks["beforeSubmitPrompt"] = ev
	tampered, _ := json.Marshal(cfg)
	if err := os.WriteFile(hooksPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}

	report := RunDoctor(DoctorOptions{WorkDir: dir, HomeDir: dir})
	if !report.HasFailures() {
		t.Fatal("expected doctor to fail when failClosed=false")
	}
	for _, c := range report.Checks {
		if c.Name == "cursor-hooks" {
			if c.Status != StatusFail || !strings.Contains(c.Detail, "beforeSubmitPrompt") {
				t.Fatalf("unexpected cursor-hooks check: %+v", c)
			}
			return
		}
	}
	t.Fatal("cursor-hooks check missing")
}

func TestDoctorDetectsInvalidPolicy(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte("version: 99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := RunDoctor(DoctorOptions{WorkDir: dir, HomeDir: dir})
	if !report.HasFailures() {
		t.Fatal("expected invalid policy to fail doctor")
	}
}

func TestDoctorWarnsAboutFailOpenHooks(t *testing.T) {
	dir := t.TempDir()
	if _, err := RunInit(InitOptions{WorkDir: dir, Mode: policy.ModeEnforce, Agents: []string{"claude", "codex"}}); err != nil {
		t.Fatal(err)
	}
	// Configs written before the hook commands failed closed.
	for _, f := range []string{".claude/settings.local.json", ".codex/scainer-config.toml"} {
		path := filepath.Join(dir, filepath.FromSlash(f))
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, bytes.ReplaceAll(b, []byte(" || exit 2"), nil), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range RunDoctor(DoctorOptions{WorkDir: dir, HomeDir: dir}).Checks {
		if (c.Name == "claude-settings" || c.Name == "codex-config") &&
			(c.Status != StatusWarn || !strings.Contains(c.Detail, "binary is missing")) {
			t.Errorf("%s = %s %q, want a fail-open warning", c.Name, c.Status, c.Detail)
		}
	}
}

// Switching a pilot to enforce without regenerating leaves fail-open hooks.
func TestDoctorWarnsAfterSwitchingPilotToEnforce(t *testing.T) {
	dir := t.TempDir()
	if _, err := RunInit(InitOptions{WorkDir: dir, Mode: policy.ModeDryRun, Agents: []string{"claude", "codex"}}); err != nil {
		t.Fatal(err)
	}
	warned := func() int {
		n := 0
		for _, c := range RunDoctor(DoctorOptions{WorkDir: dir, HomeDir: dir}).Checks {
			if strings.Contains(c.Detail, "binary is missing") {
				n++
			}
		}
		return n
	}
	if n := warned(); n != 0 {
		t.Fatalf("dry-run: %d fail-open warnings, want 0", n)
	}
	path := filepath.Join(dir, "policy.yaml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte("mode: dry-run"), []byte("mode: enforce"), 1)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if n := warned(); n != 2 {
		t.Fatalf("enforce: %d fail-open warnings, want 2", n)
	}
}
