package policy

import (
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	p, err := Parse([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != ModeEnforce || p.BuiltinSecrets != ActionBlock || p.Gateway.Listen == "" {
		t.Fatalf("bad defaults: %+v", p)
	}
}

func TestRejectsBadPolicies(t *testing.T) {
	cases := map[string]string{
		"bad version":    "version: 2\n",
		"bad mode":       "version: 1\nmode: yolo\n",
		"unknown field":  "version: 1\nmodee: enforce\n",
		"bad action":     "version: 1\nrules:\n  - {id: a, type: keywords, keywords: [x], action: nuke}\n",
		"bad regex":      "version: 1\nrules:\n  - {id: a, type: regex, pattern: '(', action: block}\n",
		"dup id":         "version: 1\nrules:\n  - {id: a, type: keywords, keywords: [x], action: log}\n  - {id: a, type: keywords, keywords: [y], action: log}\n",
		"bad upstream":   "version: 1\ngateway:\n  routes:\n    - {prefix: /v1, upstream: 'ftp://x'}\n",
		"bad prefix":     "version: 1\ngateway:\n  routes:\n    - {prefix: v1, upstream: 'https://x.example'}\n",
		"bad builtin":    "version: 1\nbuiltin_secrets: maybe\n",
		"missing id":     "version: 1\nrules:\n  - {type: keywords, keywords: [x], action: log}\n",
		"missing kwords":         "version: 1\nrules:\n  - {id: a, type: keywords, action: log}\n",
		"bad redaction mode":     "version: 1\nredaction:\n  mode: magic\n",
		"restore with static":    "version: 1\nredaction:\n  mode: static\n  restore_in_response: true\n",
		"bad builtin_pii":        "version: 1\nbuiltin_pii: maybe\n",
		"bad severity":           "version: 1\nrules:\n  - {id: a, type: keywords, keywords: [x], action: log, severity: extreme}\n",
		"negative min_entropy":   "version: 1\nrules:\n  - {id: a, type: regex, pattern: 'x+', action: log, min_entropy: -1}\n",
		"bad allowlist regex":    "version: 1\nallowlist:\n  regexes: ['(']\n",
		"bad mcp tool glob":      "version: 1\nmcp:\n  blocked_tools: ['[']\n",
	}
	for name, y := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(y)); err == nil {
				t.Fatalf("expected error for %q", strings.TrimSpace(y))
			}
		})
	}
}

func TestExamplePolicyIsValid(t *testing.T) {
	if _, err := Load("../../policy.example.yaml"); err != nil {
		t.Fatalf("example policy invalid: %v", err)
	}
}

func TestPlaceholderRedactionConfig(t *testing.T) {
	p, err := Parse([]byte("version: 1\nredaction:\n  mode: placeholder\n  restore_in_response: true\n"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.Redaction.Mode != RedactionPlaceholder || !p.Redaction.RestoreInResponse {
		t.Fatalf("unexpected redaction config: %+v", p.Redaction)
	}
}

func TestAllowlistAndPIIPolicyConfig(t *testing.T) {
	p, err := Parse([]byte(`
version: 1
builtin_pii: redact
allow_inline_ignore: false
allowlist:
  stopwords: ["dummy"]
  regexes: ['^test-']
rules:
  - id: custom
    type: regex
    pattern: 'tok-[a-z0-9]+'
    action: block
    severity: high
    tags: ["secret", "custom"]
    min_entropy: 2.5
    allowlist:
      stopwords: ["local"]
`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.BuiltinPII != ActionRedact || p.InlineIgnoreAllowed() {
		t.Fatalf("unexpected PII/inline settings: %+v", p)
	}
	if p.Rules[0].Severity != "high" || p.Rules[0].MinEntropy != 2.5 || len(p.Rules[0].Tags) != 2 {
		t.Fatalf("unexpected rule metadata: %+v", p.Rules[0])
	}
}

func TestMCPPolicyConfig(t *testing.T) {
	p, err := Parse([]byte(`
version: 1
mcp:
  allowed_servers: ["filesystem", "github"]
  blocked_servers: ["untrusted"]
  blocked_tools: ["delete_*", "github:force_push"]
`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(p.MCP.AllowedServers) != 2 || len(p.MCP.BlockedServers) != 1 || len(p.MCP.BlockedTools) != 2 {
		t.Fatalf("unexpected mcp config: %+v", p.MCP)
	}
}
