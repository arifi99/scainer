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
		"missing kwords": "version: 1\nrules:\n  - {id: a, type: keywords, action: log}\n",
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
