package detect

import (
	"strings"
	"testing"
)

func TestShannonEntropy(t *testing.T) {
	if e := ShannonEntropy("aaaaaaaaaaaa"); e != 0 {
		t.Fatalf("expected 0 entropy for constant string, got %f", e)
	}
	if e := ShannonEntropy("aB9$kL2!mP8@qR4#vZ7%"); e < 3.8 {
		t.Fatalf("expected high entropy >= 3.8, got %f", e)
	}
}

func TestValidLuhn(t *testing.T) {
	// Standard Visa/MC test numbers (Luhn-valid).
	if !ValidLuhn("4111-1111-1111-1111") {
		t.Fatal("expected valid Luhn for 4111-1111-1111-1111")
	}
	if !ValidLuhn("5500 0000 0000 0004") {
		t.Fatal("expected valid Luhn for 5500 0000 0000 0004")
	}
	if ValidLuhn("4111-1111-1111-1112") {
		t.Fatal("expected invalid Luhn for bad check digit")
	}
	if ValidLuhn("0000-0000-0000-0000") {
		t.Fatal("expected all-zeros to be rejected")
	}
}

func TestValidIBAN(t *testing.T) {
	if !ValidIBAN("DE89 3704 0044 0532 0130 00") {
		t.Fatal("expected valid German test IBAN")
	}
	if ValidIBAN("DE00 3704 0044 0532 0130 00") {
		t.Fatal("expected invalid IBAN check digits to fail")
	}
}

func TestValidSSN(t *testing.T) {
	if !ValidSSN("123-45-6789") {
		t.Fatal("expected 123-45-6789 to be valid")
	}
	for _, bad := range []string{"000-45-6789", "666-45-6789", "900-45-6789", "123-00-6789", "123-45-0000"} {
		if ValidSSN(bad) {
			t.Fatalf("expected %s to be invalid", bad)
		}
	}
}

func TestBuiltinSecretsExtended(t *testing.T) {
	detectors := BuiltinSecrets()
	scanAll := func(text string) []string {
		var ids []string
		for _, d := range detectors {
			if len(d.Detect(text)) > 0 {
				ids = append(ids, d.ID())
			}
		}
		return ids
	}

	positives := map[string]string{
		"builtin/stripe-secret-key":     "sk_" + "live_" + "51H8xYz9AbCdEfGhIjKlMnOp",
		"builtin/gitlab-pat":            "glpat-" + strings.Repeat("x", 20),
		"builtin/gcp-api-key":           "AIza" + strings.Repeat("A", 35),
		"builtin/hashicorp-vault-token": "hvs." + strings.Repeat("Z", 24),
		"builtin/huggingface-token":     "hf_" + strings.Repeat("k", 34),
		"builtin/sendgrid-api-key":      "SG." + strings.Repeat("a", 22) + "." + strings.Repeat("b", 43),
		"builtin/slack-webhook":         "https://hooks.slack.com/services/T00000000/B00000000/" + strings.Repeat("X", 24),
		"builtin/aws-secret-access-key": `aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9z8kL4mN2p"`,
		"builtin/generic-api-key":       `api_key = "k9PmQ2xL8vR4nT7wZ5yB1c3d"`,
	}

	for wantID, sample := range positives {
		got := scanAll(sample)
		found := false
		for _, id := range got {
			if id == wantID {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected %s to match %q, got %v", wantID, sample, got)
		}
	}

	// Negative tests: low entropy or stopwords must not trigger generic-api-key.
	for _, benign := range []string{
		`api_key = "aaaaaaaaaaaaaaaaaaaaaaaa"`,
		`api_key = "example_dummy_placeholder_key_123"`,
	} {
		if got := scanAll(benign); len(got) > 0 {
			t.Fatalf("expected benign %q to not match, got %v", benign, got)
		}
	}
}

func TestBuiltinPII(t *testing.T) {
	detectors := BuiltinPII()
	scanAll := func(text string) []string {
		var ids []string
		for _, d := range detectors {
			if len(d.Detect(text)) > 0 {
				ids = append(ids, d.ID())
			}
		}
		return ids
	}

	if got := scanAll("Card 4111-1111-1111-1111 and SSN 123-45-6789"); len(got) < 2 {
		t.Fatalf("expected card and SSN matches, got %v", got)
	}
	if got := scanAll("IBAN DE89 3704 0044 0532 0130 00"); len(got) != 1 || got[0] != "builtin/pii-iban" {
		t.Fatalf("expected IBAN match, got %v", got)
	}
	if got := scanAll("Contact user@example.com or 000-00-0000"); len(got) != 0 {
		t.Fatalf("expected example email and invalid SSN to be ignored, got %v", got)
	}
	if got := scanAll("Reach alice@acme-corp.io"); len(got) != 1 || got[0] != "builtin/pii-email" {
		t.Fatalf("expected real-domain email match, got %v", got)
	}
}
