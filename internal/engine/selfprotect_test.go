package engine

import (
	"testing"

	"scainer/internal/policy"
)

func TestSelfProtectionOnlyOnToolScan(t *testing.T) {
	e := mustEngine(t, "version: 1\n")
	cmds := []string{
		"rm .cursor/hooks.json",
		"rm -f /Users/x/proj/.cursor/hooks/scainer.sh",
		"sed -i '' 's/true/false/' .claude/settings.json",
		"echo '' > .claude/settings.local.json",
		"mv ~/.codex/config.toml /tmp",
		"truncate -s0 .codex/hooks.json",
		`del C:\proj\.cursor\hooks.json`,
		"cat /etc/codex/requirements.toml",
		"python -c \"import os;os.remove('/Library/Application Support/Cursor/hooks.json')\"",
	}
	for _, c := range cmds {
		if r := e.ScanTool(c); r.Action != policy.ActionBlock {
			t.Errorf("ScanTool(%q) action=%q, want block", c, r.Action)
		}
		// Plain text surfaces must not trip on a mention.
		if r := e.Scan(c); !r.Clean() {
			t.Errorf("Scan(%q) must be clean, got %+v", c, r.Matches)
		}
	}
}

func TestSelfProtectionAllowsOrdinaryCommands(t *testing.T) {
	e := mustEngine(t, "version: 1\n")
	for _, c := range []string{"ls -la", "go test ./...", "cat src/settings.json", "rm build/hooks.json", "echo hello"} {
		if r := e.ScanTool(c); !r.Clean() {
			t.Errorf("ScanTool(%q) should be clean, got %+v", c, r.Matches)
		}
	}
}

func TestSelfProtectionOffAndWarn(t *testing.T) {
	off := mustEngine(t, "version: 1\nself_protection: \"off\"\n")
	if r := off.ScanTool("rm .cursor/hooks.json"); !r.Clean() {
		t.Fatalf("off: want clean, got %+v", r)
	}
	warn := mustEngine(t, "version: 1\nself_protection: warn\n")
	if r := warn.ScanTool("rm .cursor/hooks.json"); r.Action != policy.ActionWarn {
		t.Fatalf("warn: got %q", r.Action)
	}
}

func TestProtectedFilesExtra(t *testing.T) {
	e := mustEngine(t, "version: 1\nprotected_files: ['/opt/scainer/policy.yaml']\n")
	if r := e.ScanTool("vi /opt/scainer/policy.yaml"); r.Action != policy.ActionBlock {
		t.Fatalf("extra protected file not blocked: %+v", r)
	}
	if r := e.ScanTool("vi /opt/other/policy.yaml"); !r.Clean() {
		t.Fatalf("unrelated path must be clean: %+v", r)
	}
}
