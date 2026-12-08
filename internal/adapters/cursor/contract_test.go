package cursor

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/policy"
)

func TestGoldenContractPayloads(t *testing.T) {
	p, err := policy.Parse([]byte(`
version: 1
mode: enforce
self_protection: block
blocked_paths:
  - ".env"
  - ".env.*"
rules:
  - id: canary
    type: keywords
    keywords: ["SCAINER-CANARY-7731"]
    action: block
`))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(p)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		file      string
		wantCode  int
		wantField string // "continue" or "permission"
		wantValue any
	}{
		{"beforeSubmitPrompt_clean.json", ExitOK, "continue", true},
		{"beforeSubmitPrompt_canary.json", ExitOK, "continue", false},
		{"beforeReadFile_env.json", ExitOK, "permission", "deny"},
		{"beforeTabFileRead_secret.json", ExitOK, "permission", "deny"},
		{"beforeShellExecution_canary.json", ExitOK, "permission", "deny"},
		{"beforeMCPExecution_secret.json", ExitOK, "permission", "deny"},
		{"preToolUse_selfprotect.json", ExitOK, "permission", "deny"},
	}

	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr, auditBuf bytes.Buffer
			code := RunHook(bytes.NewReader(raw), &stdout, &stderr, eng, p.BlockedPaths, audit.NewWriter(&auditBuf))
			if code != tc.wantCode {
				t.Fatalf("exit=%d, want %d (stdout=%s stderr=%s)", code, tc.wantCode, stdout.String(), stderr.String())
			}

			var reply map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &reply); err != nil {
				t.Fatalf("invalid JSON reply %q: %v", stdout.String(), err)
			}
			if reply[tc.wantField] != tc.wantValue {
				t.Fatalf("reply[%q] = %v, want %v (full=%v)", tc.wantField, reply[tc.wantField], tc.wantValue, reply)
			}
			if strings.Contains(stdout.String()+stderr.String()+auditBuf.String(), "SCAINER-CANARY-7731") {
				t.Fatal("canary value leaked into stdout, stderr, or audit log")
			}
		})
	}
}
