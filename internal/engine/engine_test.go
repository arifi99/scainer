package engine

import (
	"strings"
	"testing"

	"scainer/internal/policy"
)

func mustEngine(t *testing.T, yaml string) *Engine {
	t.Helper()
	p, err := policy.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	e, err := New(p)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	return e
}

// Fake credentials are assembled at runtime so this file does not trip
// secret scanners.
func fakeGitHubToken() string { return "ghp_" + strings.Repeat("a", 36) }

func TestCleanText(t *testing.T) {
	e := mustEngine(t, "version: 1\n")
	if r := e.Scan("hello world, nothing secret here"); !r.Clean() {
		t.Fatalf("expected clean, got %+v", r)
	}
}

func TestBuiltinSecretBlocks(t *testing.T) {
	e := mustEngine(t, "version: 1\n")
	r := e.Scan("token is " + fakeGitHubToken())
	if r.Action != policy.ActionBlock || !r.Enforced {
		t.Fatalf("want enforced block, got action=%q enforced=%v", r.Action, r.Enforced)
	}
	if ids := r.RuleIDs(); len(ids) != 1 || ids[0] != "builtin/github-token" {
		t.Fatalf("unexpected rule ids %v", ids)
	}
}

func TestBuiltinOff(t *testing.T) {
	e := mustEngine(t, "version: 1\nbuiltin_secrets: \"off\"\n")
	if r := e.Scan(fakeGitHubToken()); !r.Clean() {
		t.Fatalf("builtin off should not match, got %+v", r)
	}
}

func TestKeywordRedact(t *testing.T) {
	e := mustEngine(t, `
version: 1
rules:
  - id: client
    type: keywords
    keywords: ["Acme Corp"]
    action: redact
`)
	r := e.Scan("Working for ACME corp on a deal for acme corp.")
	if r.Action != policy.ActionRedact {
		t.Fatalf("want redact, got %q", r.Action)
	}
	want := "Working for [REDACTED:client] on a deal for [REDACTED:client]."
	if r.Redacted != want {
		t.Fatalf("redacted = %q, want %q", r.Redacted, want)
	}
}

func TestStrongestActionWins(t *testing.T) {
	e := mustEngine(t, `
version: 1
rules:
  - id: soft
    type: keywords
    keywords: ["foo"]
    action: warn
  - id: hard
    type: keywords
    keywords: ["bar"]
    action: block
`)
	if r := e.Scan("foo bar"); r.Action != policy.ActionBlock {
		t.Fatalf("want block, got %q", r.Action)
	}
}

func TestOverlappingRedactionLeavesNoFragment(t *testing.T) {
	e := mustEngine(t, `
version: 1
rules:
  - id: a
    type: regex
    pattern: 'secret-[0-9]+'
    action: redact
  - id: b
    type: regex
    pattern: '[0-9]+-tail'
    action: redact
`)
	r := e.Scan("x secret-123-tail y")
	if strings.Contains(r.Redacted, "123") || strings.Contains(r.Redacted, "tail") {
		t.Fatalf("fragment leaked: %q", r.Redacted)
	}
}

func TestDryRunNotEnforced(t *testing.T) {
	e := mustEngine(t, "version: 1\nmode: dry-run\n")
	r := e.Scan(fakeGitHubToken())
	if r.Clean() || r.Enforced {
		t.Fatalf("want detected but not enforced, got %+v", r)
	}
}

func TestVaultDeterministicPlaceholdersAndRestore(t *testing.T) {
	e := mustEngine(t, `
version: 1
redaction:
  mode: placeholder
  restore_in_response: true
rules:
  - id: client-name
    type: keywords
    keywords: ["Acme Corp", "Beta LLC"]
    action: redact
`)
	v := NewVault()
	r1 := e.ScanWithVault("Deal for Acme Corp and Beta LLC", v)
	r2 := e.ScanWithVault("Follow up on Acme Corp", v)

	if r1.Redacted != "Deal for SCAINER_REDACT_CLIENT_NAME_001 and SCAINER_REDACT_CLIENT_NAME_002" {
		t.Fatalf("unexpected r1.Redacted: %q", r1.Redacted)
	}
	if r2.Redacted != "Follow up on SCAINER_REDACT_CLIENT_NAME_001" {
		t.Fatalf("expected deterministic reuse of _001, got: %q", r2.Redacted)
	}
	restored := v.Restore("Summary for SCAINER_REDACT_CLIENT_NAME_001 & SCAINER_REDACT_CLIENT_NAME_002.")
	if restored != "Summary for Acme Corp & Beta LLC." {
		t.Fatalf("unexpected Restore: %q", restored)
	}
}

func TestVaultOverlappingSpansMerged(t *testing.T) {
	e := mustEngine(t, `
version: 1
redaction:
  mode: placeholder
rules:
  - id: a
    type: regex
    pattern: 'secret-[0-9]+'
    action: redact
  - id: b
    type: regex
    pattern: '[0-9]+-tail'
    action: redact
`)
	v := NewVault()
	r := e.ScanWithVault("x secret-123-tail y", v)
	if r.Redacted != "x SCAINER_REDACT_A_001 y" {
		t.Fatalf("unexpected merged placeholder: %q", r.Redacted)
	}
	if got := v.Restore(r.Redacted); got != "x secret-123-tail y" {
		t.Fatalf("restore failed: %q", got)
	}
}

func TestAllowlistAndInlineIgnore(t *testing.T) {
	e := mustEngine(t, `
version: 1
builtin_secrets: "off"
allowlist:
  stopwords: ["example-safe"]
  regexes: ['^tok-dev-']
rules:
  - id: custom-tok
    type: regex
    pattern: 'tok-[a-z0-9-]+'
    action: block
    allowlist:
      stopwords: ["sandbox"]
`)
	if r := e.Scan("using tok-example-safe-123"); !r.Clean() {
		t.Fatalf("expected global stopword allowlist to suppress match, got %+v", r)
	}
	if r := e.Scan("using tok-dev-999"); !r.Clean() {
		t.Fatalf("expected global regex allowlist to suppress match, got %+v", r)
	}
	if r := e.Scan("using tok-sandbox-1"); !r.Clean() {
		t.Fatalf("expected rule allowlist to suppress match, got %+v", r)
	}
	if r := e.Scan("using tok-prod-999 # scainer:ignore"); !r.Clean() {
		t.Fatalf("expected scainer:ignore to suppress line match, got %+v", r)
	}
	if r := e.Scan("using tok-prod-999"); r.Action != policy.ActionBlock {
		t.Fatalf("expected real token to block, got %+v", r)
	}

	// When allow_inline_ignore: false, scainer:ignore must NOT suppress.
	strict := mustEngine(t, `
version: 1
builtin_secrets: "off"
allow_inline_ignore: false
rules:
  - id: custom-tok
    type: regex
    pattern: 'tok-[a-z0-9-]+'
    action: block
`)
	if r := strict.Scan("using tok-prod-999 # scainer:ignore"); r.Action != policy.ActionBlock {
		t.Fatalf("expected strict engine to ignore scainer:ignore marker, got %+v", r)
	}
}

func TestBuiltinPIIAndMinEntropy(t *testing.T) {
	e := mustEngine(t, `
version: 1
builtin_secrets: "off"
builtin_pii: redact
rules:
  - id: high-ent
    type: regex
    pattern: 'ent:[A-Za-z0-9]+'
    action: block
    min_entropy: 3.5
`)
	if r := e.Scan("Card 4111-1111-1111-1111"); r.Action != policy.ActionRedact || !strings.Contains(r.Redacted, "[REDACTED:builtin/pii-credit-card]") {
		t.Fatalf("expected Luhn card to redact, got %+v", r)
	}
	if r := e.Scan("ent:aaaaaaaaaaaa"); !r.Clean() {
		t.Fatalf("expected low-entropy match to be skipped, got %+v", r)
	}
	if r := e.Scan("ent:aB9kL2mP8qR4vZ7"); r.Action != policy.ActionBlock {
		t.Fatalf("expected high-entropy match to block, got %+v", r)
	}
}
