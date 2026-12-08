package detect

// BuiltinSecrets returns Gitleaks-grade detectors for cloud keys, VCS/registry
// tokens, AI/SaaS API keys, private keys, JWTs, database URIs, and
// entropy-gated generic secrets.
func BuiltinSecrets() []Detector {
	configs := []ValidatedRegexConfig{
		// Cloud & Infrastructure
		{ID: "builtin/aws-access-key-id", Pattern: `\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`},
		{
			ID:              "builtin/aws-secret-access-key",
			Pattern:         `(?i)(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`,
			SecretGroup:     1,
			MinEntropy:      3.5,
			Keywords:        []string{"aws_secret"},
			FilterStopwords: true,
		},
		{ID: "builtin/gcp-api-key", Pattern: `\bAIza[0-9A-Za-z_-]{35}\b`},
		{ID: "builtin/gcp-service-account", Pattern: `"type"\s*:\s*"service_account"`},
		{
			ID:          "builtin/azure-storage-key",
			Pattern:     `(?i)AccountKey=([A-Za-z0-9+/=]{44,88})`,
			SecretGroup: 1,
			MinEntropy:  3.5,
			Keywords:    []string{"accountkey="},
		},
		{ID: "builtin/hashicorp-vault-token", Pattern: `\bhv[sbr]\.[A-Za-z0-9_-]{24,}\b`},

		// VCS, CI & Package Registries
		{ID: "builtin/github-token", Pattern: `\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`},
		{ID: "builtin/gitlab-pat", Pattern: `\bglpat-[A-Za-z0-9_-]{20,}\b`},
		{ID: "builtin/npm-token", Pattern: `\bnpm_[A-Za-z0-9]{36}\b`},
		{ID: "builtin/pypi-token", Pattern: `\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b`},

		// AI & SaaS APIs
		{ID: "builtin/anthropic-api-key", Pattern: `\bsk-ant-[A-Za-z0-9_-]{20,}\b`},
		{ID: "builtin/openai-api-key", Pattern: `\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b`},
		{ID: "builtin/huggingface-token", Pattern: `\bhf_[A-Za-z0-9]{34,}\b`},
		{ID: "builtin/stripe-secret-key", Pattern: `\b[sr]k_live_[A-Za-z0-9]{24,}\b`},
		{ID: "builtin/slack-token", Pattern: `\bxox[baprs]-[A-Za-z0-9-]{10,}\b`},
		{ID: "builtin/slack-webhook", Pattern: `https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24,}`},
		{ID: "builtin/twilio-api-key", Pattern: `\bSK[0-9a-fA-F]{32}\b`, MinEntropy: 3.0},
		{ID: "builtin/sendgrid-api-key", Pattern: `\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`},

		// Crypto, Auth & Databases
		{ID: "builtin/private-key-block", Pattern: `-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----`},
		{ID: "builtin/jwt", Pattern: `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`},
		{ID: "builtin/url-credentials", Pattern: `(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s@]+@`},
		{
			ID:              "builtin/generic-api-key",
			Pattern:         `(?i)(?:api[_-]?key|secret[_-]?key|auth[_-]?token|access[_-]?token)\s*[:=]\s*["']([A-Za-z0-9_\-+/=]{20,})["']`,
			SecretGroup:     1,
			MinEntropy:      3.8,
			Keywords:        []string{"key", "token", "secret"},
			FilterStopwords: true,
		},
	}

	out := make([]Detector, 0, len(configs))
	for _, cfg := range configs {
		d, err := NewValidatedRegex(cfg)
		if err != nil {
			panic("detect: bad builtin pattern " + cfg.ID + ": " + err.Error())
		}
		out = append(out, d)
	}
	return out
}
