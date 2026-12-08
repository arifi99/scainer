package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scainer/internal/audit"
)

func writeJSONL(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAggregateMultiFileAndDaysFilter(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	evJSON := func(ev audit.Event) string {
		b, _ := json.Marshal(ev)
		return string(b)
	}

	f1 := filepath.Join(dir, "dev1.jsonl")
	writeJSONL(t, f1, []string{
		evJSON(audit.Event{Time: now.AddDate(0, 0, -15), Surface: "hook", Agent: "cursor", Action: "block", Enforced: false, Outcome: "dry-run", RuleIDs: []string{"old-rule"}, Matches: 1}),
		evJSON(audit.Event{Time: now.AddDate(0, 0, -2), Surface: "hook", Agent: "cursor", Action: "block", Enforced: false, Outcome: "dry-run", RuleIDs: []string{"builtin/aws-access-key-id"}, Matches: 1}),
		evJSON(audit.Event{Time: now.AddDate(0, 0, -1), Surface: "mcp-response", Agent: "postgres", Action: "block", Enforced: true, Outcome: "blocked", RuleIDs: []string{"builtin/github-token"}, Matches: 2}),
		"{not-valid-json",
	})

	f2 := filepath.Join(dir, "dev2.jsonl")
	writeJSONL(t, f2, []string{
		evJSON(audit.Event{Time: now.AddDate(0, 0, -1), Surface: "gateway", Action: "redact", Enforced: false, Outcome: "dry-run", RuleIDs: []string{"client-code-names"}, Matches: 3}),
		evJSON(audit.Event{Time: now.Add(-2 * time.Hour), Surface: "hook", Agent: "claude-code", Action: "block", Enforced: true, Outcome: "blocked", RuleIDs: []string{"self-protection"}, Matches: 1}),
	})

	since := now.AddDate(0, 0, -7)
	sum, err := LoadFiles([]string{f1, f2}, since)
	if err != nil {
		t.Fatal(err)
	}

	if sum.SkippedLines != 1 {
		t.Fatalf("want 1 skipped line, got %d", sum.SkippedLines)
	}
	if sum.TotalEvents != 4 || sum.TotalMatches != 7 {
		t.Fatalf("unexpected totals: events=%d matches=%d", sum.TotalEvents, sum.TotalMatches)
	}
	if sum.DryRunEvents != 2 || sum.WouldBlock != 1 || sum.WouldRedact != 1 {
		t.Fatalf("unexpected dry-run stats: %+v", sum)
	}
	if sum.EnforcedEvents != 2 || sum.Blocked != 2 {
		t.Fatalf("unexpected enforced stats: %+v", sum)
	}
	if len(sum.ByRule) != 4 {
		t.Fatalf("expected 4 rules, got %d", len(sum.ByRule))
	}
	// Recommendations should mention enforce switch, self-protection tampering, and MCP proxy.
	recs := strings.Join(sum.Recommendations, "\n")
	if !strings.Contains(recs, "mode: enforce") || !strings.Contains(recs, "tampering") || !strings.Contains(recs, "mcp-proxy") {
		t.Fatalf("missing expected recommendations:\n%s", recs)
	}
}

func TestRenderTextMarkdownAndHTML(t *testing.T) {
	s := Aggregate([]audit.Event{
		{
			Time:     time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
			Surface:  "hook",
			Agent:    "cursor",
			Action:   "block",
			Enforced: false,
			Outcome:  "dry-run",
			RuleIDs:  []string{`<script>alert(1)</script>`},
			Matches:  2,
		},
	})

	var txt, md, html bytes.Buffer
	RenderText(&txt, s)
	RenderMarkdown(&md, s)
	if err := RenderHTML(&html, s); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(txt.String(), "Total Events:") || !strings.Contains(txt.String(), "would-block: 1") {
		t.Fatalf("unexpected text output:\n%s", txt.String())
	}
	if !strings.Contains(md.String(), "# scainer Shadow Risk Audit Report") || !strings.Contains(md.String(), "Zero-Secret-Egress") {
		t.Fatalf("unexpected markdown output:\n%s", md.String())
	}
	if strings.Contains(html.String(), "<script>alert(1)</script>") {
		t.Fatal("HTML output did not escape rule ID")
	}
	if !strings.Contains(html.String(), "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected escaped script tag in HTML output")
	}
}

func TestEmptyLogHandledGracefully(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := LoadFiles([]string{empty}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if sum.TotalEvents != 0 {
		t.Fatalf("expected 0 events, got %d", sum.TotalEvents)
	}
	var html bytes.Buffer
	if err := RenderHTML(&html, sum); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html.String(), "No sensitive-data events recorded") {
		t.Fatalf("expected empty-state recommendation in HTML")
	}
}
