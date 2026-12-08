package report

import (
	"fmt"
	"html/template"
	"io"
	"strings"
)

// RenderText writes a terminal-friendly Shadow Risk Audit summary to w.
func RenderText(w io.Writer, s *Summary) {
	fmt.Fprintln(w, "scainer Shadow Risk Audit Report")
	fmt.Fprintln(w, strings.Repeat("=", 32))
	if !s.FirstEvent.IsZero() {
		fmt.Fprintf(w, "Window:          %s -> %s\n", s.FirstEvent.UTC().Format("2006-01-02 15:04 UTC"), s.LastEvent.UTC().Format("2006-01-02 15:04 UTC"))
	}
	fmt.Fprintf(w, "Total Events:    %d (%d matches)\n", s.TotalEvents, s.TotalMatches)
	fmt.Fprintf(w, "Enforced:        %d (blocked: %d, redacted: %d)\n", s.EnforcedEvents, s.Blocked, s.Redacted)
	fmt.Fprintf(w, "Dry-Run:         %d (would-block: %d, would-redact: %d, would-warn: %d, would-log: %d)\n",
		s.DryRunEvents, s.WouldBlock, s.WouldRedact, s.WouldWarn, s.WouldLog)
	if s.SkippedLines > 0 {
		fmt.Fprintf(w, "Skipped Lines:   %d malformed JSONL lines\n", s.SkippedLines)
	}

	writeTextBuckets := func(title string, bs []Bucket) {
		if len(bs) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s:\n", title)
		for _, b := range bs {
			fmt.Fprintf(w, "  %-24s %6d (%5.1f%%)\n", b.Key, b.Count, b.Pct)
		}
	}
	writeTextBuckets("By Agent", s.ByAgent)
	writeTextBuckets("By Surface", s.BySurface)

	if len(s.ByRule) > 0 {
		fmt.Fprintln(w, "\nTop Rules:")
		for _, r := range s.ByRule {
			fmt.Fprintf(w, "  %-28s %6d events  %6d matches (%5.1f%%)\n", r.RuleID, r.Events, r.Matches, r.Pct)
		}
	}
	writeTextBuckets("Daily Trend", s.ByDay)

	if len(s.Recommendations) > 0 {
		fmt.Fprintln(w, "\nRecommendations:")
		for _, rec := range s.Recommendations {
			fmt.Fprintf(w, "  - %s\n", rec)
		}
	}
	fmt.Fprintln(w, "\nNote: Metadata only — matched secret values are never recorded.")
}

// RenderMarkdown writes a GFM Markdown Shadow Risk Audit report to w.
func RenderMarkdown(w io.Writer, s *Summary) {
	fmt.Fprintln(w, "# scainer Shadow Risk Audit Report")
	fmt.Fprintln(w)
	if !s.FirstEvent.IsZero() {
		fmt.Fprintf(w, "**Window:** `%s` to `%s`\n\n", s.FirstEvent.UTC().Format("2006-01-02 15:04 UTC"), s.LastEvent.UTC().Format("2006-01-02 15:04 UTC"))
	}
	fmt.Fprintln(w, "## Executive Summary")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Metric | Value |")
	fmt.Fprintln(w, "|---|---|")
	fmt.Fprintf(w, "| Total Flagged Events | %d (%d matches) |\n", s.TotalEvents, s.TotalMatches)
	fmt.Fprintf(w, "| Enforced Events | %d (blocked: %d, redacted: %d) |\n", s.EnforcedEvents, s.Blocked, s.Redacted)
	fmt.Fprintf(w, "| Dry-Run Events | %d (would-block: %d, would-redact: %d, would-warn: %d) |\n",
		s.DryRunEvents, s.WouldBlock, s.WouldRedact, s.WouldWarn)
	fmt.Fprintln(w)

	writeMDTable := func(heading, col string, bs []Bucket) {
		if len(bs) == 0 {
			return
		}
		fmt.Fprintf(w, "## %s\n\n| %s | Events | Share |\n|---|---|---|\n", heading, col)
		for _, b := range bs {
			fmt.Fprintf(w, "| `%s` | %d | %.1f%% |\n", b.Key, b.Count, b.Pct)
		}
		fmt.Fprintln(w)
	}
	writeMDTable("By Agent", "Agent", s.ByAgent)
	writeMDTable("By Surface", "Surface", s.BySurface)

	if len(s.ByRule) > 0 {
		fmt.Fprintln(w, "## Top Triggered Rules\n\n| Rule ID | Events | Matches | Dry-Run | Enforced | Share |\n|---|---|---|---|---|---|")
		for _, r := range s.ByRule {
			fmt.Fprintf(w, "| `%s` | %d | %d | %d | %d | %.1f%% |\n",
				r.RuleID, r.Events, r.Matches, r.DryRunEvents, r.EnforcedEvents, r.Pct)
		}
		fmt.Fprintln(w)
	}
	writeMDTable("Daily Trend", "Date (UTC)", s.ByDay)

	if len(s.Recommendations) > 0 {
		fmt.Fprintln(w, "## Recommendations")
		fmt.Fprintln(w)
		for _, rec := range s.Recommendations {
			fmt.Fprintf(w, "- %s\n", rec)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "> **Zero-Secret-Egress:** Metadata only — no matched secret values, prompts, or source code were recorded.")
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"fmtPct": func(p float64) string { return fmt.Sprintf("%.1f%%", p) },
	"fmtTime": func(t interface{ Format(string) string }) string {
		return t.Format("2006-01-02 15:04 UTC")
	},
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>scainer Shadow Risk Audit Report</title>
<style>
  :root { --bg:#f8fafc; --card:#ffffff; --text:#0f172a; --muted:#475569; --border:#e2e8f0; --accent:#2563eb; --danger:#dc2626; --warn:#d97706; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 32px; line-height: 1.5; }
  .wrap { max-width: 960px; margin: 0 auto; }
  h1 { margin: 0 0 4px; font-size: 26px; }
  .sub { color: var(--muted); font-size: 14px; margin-bottom: 24px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 24px; }
  .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  .kpi .label { font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
  .kpi .val { font-size: 28px; font-weight: 700; margin-top: 4px; }
  .kpi.danger .val { color: var(--danger); }
  .kpi.warn .val { color: var(--warn); }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-bottom: 20px; }
  .card h2 { margin: 0 0 12px; font-size: 17px; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; }
  .bar-bg { background: #e2e8f0; border-radius: 999px; height: 8px; width: 120px; overflow: hidden; display: inline-block; vertical-align: middle; margin-right: 8px; }
  .bar-fill { background: var(--accent); height: 100%; }
  ul { margin: 0; padding-left: 20px; }
  li { margin-bottom: 6px; }
  .footer { font-size: 12px; color: var(--muted); text-align: center; margin-top: 24px; }
  @media print { body { background: #fff; padding: 0; } .card, .kpi { break-inside: avoid; } }
</style>
</head>
<body>
<div class="wrap">
  <h1>scainer Shadow Risk Audit Report</h1>
  <div class="sub">Generated {{.GeneratedAt.UTC.Format "2006-01-02 15:04 UTC"}}{{if not .FirstEvent.IsZero}} &middot; Window: {{.FirstEvent.UTC.Format "2006-01-02 15:04"}} to {{.LastEvent.UTC.Format "2006-01-02 15:04"}} UTC{{end}}</div>

  <div class="kpis">
    <div class="kpi"><div class="label">Total Events</div><div class="val">{{.TotalEvents}}</div></div>
    <div class="kpi danger"><div class="label">Would Block (Dry-Run)</div><div class="val">{{.WouldBlock}}</div></div>
    <div class="kpi danger"><div class="label">Blocked (Enforced)</div><div class="val">{{.Blocked}}</div></div>
    <div class="kpi warn"><div class="label">Redacted / Would Redact</div><div class="val">{{.Redacted}} / {{.WouldRedact}}</div></div>
  </div>

  {{if .ByRule}}
  <div class="card">
    <h2>Top Triggered Rules</h2>
    <table>
      <thead><tr><th>Rule ID</th><th>Events</th><th>Matches</th><th>Dry-Run</th><th>Enforced</th><th>Share</th></tr></thead>
      <tbody>
      {{range .ByRule}}
        <tr>
          <td><code>{{.RuleID}}</code></td><td>{{.Events}}</td><td>{{.Matches}}</td><td>{{.DryRunEvents}}</td><td>{{.EnforcedEvents}}</td>
          <td><span class="bar-bg"><span class="bar-fill" style="width:{{fmtPct .Pct}}"></span></span>{{fmtPct .Pct}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
  </div>
  {{end}}

  {{if .ByAgent}}
  <div class="card">
    <h2>By Agent</h2>
    <table>
      <thead><tr><th>Agent</th><th>Events</th><th>Share</th></tr></thead>
      <tbody>
      {{range .ByAgent}}
        <tr><td><code>{{.Key}}</code></td><td>{{.Count}}</td><td><span class="bar-bg"><span class="bar-fill" style="width:{{fmtPct .Pct}}"></span></span>{{fmtPct .Pct}}</td></tr>
      {{end}}
      </tbody>
    </table>
  </div>
  {{end}}

  {{if .BySurface}}
  <div class="card">
    <h2>By Surface</h2>
    <table>
      <thead><tr><th>Surface</th><th>Events</th><th>Share</th></tr></thead>
      <tbody>
      {{range .BySurface}}
        <tr><td><code>{{.Key}}</code></td><td>{{.Count}}</td><td><span class="bar-bg"><span class="bar-fill" style="width:{{fmtPct .Pct}}"></span></span>{{fmtPct .Pct}}</td></tr>
      {{end}}
      </tbody>
    </table>
  </div>
  {{end}}

  {{if .ByDay}}
  <div class="card">
    <h2>Daily Trend (UTC)</h2>
    <table>
      <thead><tr><th>Date</th><th>Events</th><th>Share</th></tr></thead>
      <tbody>
      {{range .ByDay}}
        <tr><td>{{.Key}}</td><td>{{.Count}}</td><td>{{fmtPct .Pct}}</td></tr>
      {{end}}
      </tbody>
    </table>
  </div>
  {{end}}

  <div class="card">
    <h2>Recommendations</h2>
    <ul>
    {{range .Recommendations}}
      <li>{{.}}</li>
    {{end}}
    </ul>
  </div>

  <div class="footer">Zero-Secret-Egress Attestation: This report is built exclusively from metadata-only audit logs. No matched secret values, prompts, or source code were recorded.</div>
</div>
</body>
</html>
`))

// RenderHTML writes a self-contained, print-ready HTML Shadow Risk Audit report to w.
func RenderHTML(w io.Writer, s *Summary) error {
	return htmlTmpl.Execute(w, s)
}
