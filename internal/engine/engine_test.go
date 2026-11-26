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
