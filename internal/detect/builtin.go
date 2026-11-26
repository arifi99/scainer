package detect

// BuiltinSecrets returns detectors for common credential formats. This is a
// small starter set; the plan is to embed the gitleaks rule set behind the
// same Detector interface.
func BuiltinSecrets() []Detector {
	defs := []struct{ id, pattern string }{
		{"builtin/aws-access-key-id", `\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`},
		{"builtin/private-key-block", `-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----`},
		{"builtin/github-token", `\bgh[pousr]_[A-Za-z0-9]{36,}\b`},
		{"builtin/slack-token", `\bxox[baprs]-[A-Za-z0-9-]{10,}\b`},
		{"builtin/anthropic-api-key", `\bsk-ant-[A-Za-z0-9_-]{20,}\b`},
		{"builtin/openai-api-key", `\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b`},
		{"builtin/jwt", `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`},
		{"builtin/url-credentials", `(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s@]+@`},
	}
	out := make([]Detector, 0, len(defs))
	for _, d := range defs {
		r, err := NewRegex(d.id, d.pattern)
		if err != nil {
			panic("detect: bad builtin pattern " + d.id + ": " + err.Error())
		}
		out = append(out, r)
	}
	return out
}
