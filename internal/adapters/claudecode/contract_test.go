package claudecode

import (
	"bytes"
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
		file     string
		agent    string
		wantCode int
	}{
		{"user_prompt_clean.json", "claude-code", ExitOK},
		{"user_prompt_canary.json", "claude-code", ExitBlock},
		{"pre_tool_use_bash_canary.json", "claude-code", ExitBlock},
		{"pre_tool_use_write_selfprotect.json", "claude-code", ExitBlock},
		{"codex_pre_tool_use_canary.json", "codex", ExitBlock},
	}

	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			var stderr, auditBuf bytes.Buffer
			code := RunHook(bytes.NewReader(raw), &stderr, eng, audit.NewWriter(&auditBuf), tc.agent)
			if code != tc.wantCode {
				t.Fatalf("exit=%d, want %d (stderr=%s)", code, tc.wantCode, stderr.String())
			}
			if strings.Contains(stderr.String()+auditBuf.String(), "SCAINER-CANARY-7731") {
				t.Fatal("canary leaked into stderr or audit log")
			}
			if tc.wantCode == ExitBlock {
				if !strings.Contains(auditBuf.String(), `"agent":"`+tc.agent+`"`) || !strings.Contains(auditBuf.String(), `"outcome":"blocked"`) {
					t.Fatalf("expected agent=%s blocked audit, got: %s", tc.agent, auditBuf.String())
				}
			}
		})
	}
}
