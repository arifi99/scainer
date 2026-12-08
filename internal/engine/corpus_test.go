package engine

import (
	"fmt"
	"strings"
	"testing"

	"scainer/internal/policy"
)

func TestCorpusAccuracy(t *testing.T) {
	e := mustEngine(t, `
version: 1
mode: enforce
builtin_secrets: block
builtin_pii: redact
rules:
  - id: client-secret
    type: keywords
    keywords: ["Acme Corp"]
    action: redact
`)

	positives := []struct {
		name string
		text string
	}{
		{"aws_access_key", "AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE"},
		{"aws_secret_key", `aws_secret_access_key = "` + "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9z8kL4mN2p" + `"`},
		{"gcp_api_key", `const key = "` + "AIza" + strings.Repeat("A", 35) + `"`},
		{"github_pat", "GITHUB_TOKEN=" + "ghp_" + strings.Repeat("a", 36)},
		{"gitlab_pat", "GITLAB_TOKEN=" + "glpat-" + strings.Repeat("x", 20)},
		{"npm_token", "//registry.npmjs.org/:_authToken=" + "npm_" + strings.Repeat("n", 36)},
		{"anthropic_key", "ANTHROPIC_API_KEY=" + "sk-ant-" + strings.Repeat("k", 24)},
		{"openai_key", "OPENAI_API_KEY=" + "sk-proj-" + strings.Repeat("o", 32)},
		{"stripe_live", "STRIPE_KEY=" + "sk_" + "live_" + "51H8xYz9AbCdEfGhIjKlMnOp"},
		{"slack_token", "SLACK_BOT=" + "xoxb-" + "1234567890-abcdef"},
		{"vault_token", "VAULT_TOKEN=" + "hvs." + strings.Repeat("V", 24)},
		{"sendgrid_key", "SENDGRID=" + "SG." + strings.Repeat("a", 22) + "." + strings.Repeat("b", 43)},
		{"hf_token", "HF_TOKEN=" + "hf_" + strings.Repeat("h", 34)},
		{"private_key", "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA..."},
		{"jwt", "Authorization: Bearer eyJ" + strings.Repeat("a", 12) + ".eyJ" + strings.Repeat("b", 12) + "." + strings.Repeat("c", 12)},
		{"postgres_uri", "DATABASE_URL=postgres://admin:supersecretpass@db.internal:5432/prod"},
		{"generic_api_key", `api_key = "` + "k9PmQ2xL8vR4nT7wZ5yB1c3d" + `"`},
		{"pii_card", "Customer card: 4111-1111-1111-1111"},
		{"pii_ssn", "Employee SSN: 123-45-6789"},
		{"pii_iban", "Wire to DE89 3704 0044 0532 0130 00"},
		{"pii_email", "Contact alice@company.io for details"},
		{"custom_keyword", "Internal memo for Acme Corp Q4 launch"},
	}

	falseNegatives := 0
	for _, tc := range positives {
		r := e.Scan(tc.text)
		if r.Clean() {
			t.Errorf("FALSE NEGATIVE [%s]: expected match on %q", tc.name, tc.text)
			falseNegatives++
		}
	}

	negatives := []struct {
		name string
		text string
	}{
		{"go_http_handler", `func handleHealth(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }`},
		{"ts_react_component", `export const Button = ({ label }: { label: string }) => <button className="btn">{label}</button>;`},
		{"python_dataclass", `@dataclass\nclass User:\n    id: int\n    role: str = "viewer"`},
		{"uuid_v4", `request_id = "550e8400-e29b-41d4-a716-446655440000"`},
		{"git_sha256", `integrity = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"`},
		{"low_entropy_key", `api_key = "aaaaaaaaaaaaaaaaaaaaaaaa"`},
		{"stopword_key", `api_key = "example_dummy_placeholder_key_123"`},
		{"aws_doc_example", `aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`},
		{"invalid_luhn", `test_card = "4111-1111-1111-1112"`},
		{"invalid_ssn_000", `fake_ssn = "000-12-3456"`},
		{"invalid_ssn_666", `fake_ssn = "666-12-3456"`},
		{"invalid_iban", `test_iban = "DE00 3704 0044 0532 0130 00"`},
		{"example_email_com", `support = "dev@example.com"`},
		{"example_email_org", `noreply = "noreply@example.org"`},
		{"semver_and_date", `version = "1.27.4" // released 2026-12-08T15:00:00Z`},
		{"sql_select", `SELECT id, created_at, status FROM orders WHERE status = 'pending' ORDER BY id DESC LIMIT 50;`},
	}

	falsePositives := 0
	for _, tc := range negatives {
		r := e.Scan(tc.text)
		if !r.Clean() {
			t.Errorf("FALSE POSITIVE [%s]: rules=%v on %q", tc.name, r.RuleIDs(), tc.text)
			falsePositives++
		}
	}

	fpRate := float64(falsePositives) / float64(len(negatives))
	if falseNegatives > 0 || fpRate >= 0.01 {
		t.Fatalf("corpus SLO failed: FN=%d FP=%d/%d (%.2f%%)", falseNegatives, falsePositives, len(negatives), fpRate*100)
	}
}

func build12KBSource(withSecret bool) string {
	var b strings.Builder
	chunk := `package service

import (
	"context"
	"fmt"
	"net/http"
)

func HandleRequest(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	id := r.Header.Get("X-Request-Id")
	if id == "" {
		return fmt.Errorf("missing request id")
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

`
	for b.Len() < 12*1024 {
		b.WriteString(chunk)
	}
	if withSecret {
		b.WriteString("\nconst leaked = \"ghp_" + strings.Repeat("x", 36) + "\"\n")
	}
	return b.String()
}

func BenchmarkEngineScan12KB(b *testing.B) {
	p, err := policy.Parse([]byte("version: 1\nmode: enforce\nbuiltin_secrets: block\nbuiltin_pii: redact\n"))
	if err != nil {
		b.Fatal(err)
	}
	e, err := New(p)
	if err != nil {
		b.Fatal(err)
	}
	doc := build12KBSource(false)
	b.SetBytes(int64(len(doc)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if r := e.Scan(doc); !r.Clean() {
			b.Fatalf("unexpected match: %v", r.RuleIDs())
		}
	}
}

func BenchmarkEngineScan12KBWithSecret(b *testing.B) {
	p, err := policy.Parse([]byte("version: 1\nmode: enforce\nbuiltin_secrets: block\n"))
	if err != nil {
		b.Fatal(err)
	}
	e, err := New(p)
	if err != nil {
		b.Fatal(err)
	}
	doc := build12KBSource(true)
	b.SetBytes(int64(len(doc)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if r := e.Scan(doc); r.Clean() {
			b.Fatal(fmt.Sprintf("expected secret match"))
		}
	}
}
