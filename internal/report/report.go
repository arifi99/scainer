// Package report aggregates scainer JSONL audit logs into executive
// Shadow Risk Audit summaries and renders them as text, Markdown, or HTML.
package report

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"scainer/internal/audit"
	"scainer/internal/policy"
)

// Bucket is a single ranked count + percentage entry.
type Bucket struct {
	Key   string  `json:"key"`
	Count int     `json:"count"`
	Pct   float64 `json:"pct"`
}

// RuleBucket tracks event and match totals per rule ID.
type RuleBucket struct {
	RuleID         string  `json:"rule_id"`
	Events         int     `json:"events"`
	Matches        int     `json:"matches"`
	DryRunEvents   int     `json:"dry_run_events"`
	EnforcedEvents int     `json:"enforced_events"`
	Pct            float64 `json:"pct"`
}

// Summary is the aggregated Shadow Risk Audit report.
type Summary struct {
	GeneratedAt     time.Time    `json:"generated_at"`
	Files           []string     `json:"files,omitempty"`
	SkippedLines    int          `json:"skipped_lines"`
	TotalEvents     int          `json:"total_events"`
	TotalMatches    int          `json:"total_matches"`
	FirstEvent      time.Time    `json:"first_event,omitempty"`
	LastEvent       time.Time    `json:"last_event,omitempty"`
	EnforcedEvents  int          `json:"enforced_events"`
	DryRunEvents    int          `json:"dry_run_events"`
	Blocked         int          `json:"blocked"`
	Redacted        int          `json:"redacted"`
	WouldBlock      int          `json:"would_block"`
	WouldRedact     int          `json:"would_redact"`
	WouldWarn       int          `json:"would_warn"`
	WouldLog        int          `json:"would_log"`
	ByAgent         []Bucket     `json:"by_agent,omitempty"`
	BySurface       []Bucket     `json:"by_surface,omitempty"`
	ByRule          []RuleBucket `json:"by_rule,omitempty"`
	ByDay           []Bucket     `json:"by_day,omitempty"`
	Recommendations []string     `json:"recommendations,omitempty"`
}

// LoadFiles reads one or more JSONL audit files, optionally filtering events
// before since, and returns an aggregated Summary.
func LoadFiles(paths []string, since time.Time) (*Summary, error) {
	if len(paths) == 0 {
		return nil, errors.New("report: at least one audit log path is required")
	}

	var events []audit.Event
	skipped := 0
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("report: open %s: %w", path, err)
		}
		br := bufio.NewReader(f)
		for {
			line, readErr := br.ReadBytes('\n')
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var ev audit.Event
				if err := json.Unmarshal(trimmed, &ev); err != nil {
					skipped++
				} else if since.IsZero() || ev.Time.IsZero() || !ev.Time.Before(since) {
					events = append(events, ev)
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					break
				}
				_ = f.Close()
				return nil, fmt.Errorf("report: read %s: %w", path, readErr)
			}
		}
		_ = f.Close()
	}

	s := Aggregate(events)
	s.Files = append([]string(nil), paths...)
	s.SkippedLines = skipped
	return s, nil
}

// Aggregate computes a Summary from a slice of audit events.
func Aggregate(events []audit.Event) *Summary {
	s := &Summary{
		GeneratedAt: time.Now().UTC(),
		TotalEvents: len(events),
	}

	agentCounts := map[string]int{}
	surfaceCounts := map[string]int{}
	dayCounts := map[string]int{}
	ruleMap := map[string]*RuleBucket{}
	hasMCP := false
	var selfProtRules []string
	seenSelfProt := map[string]bool{}

	for _, ev := range events {
		s.TotalMatches += ev.Matches
		if !ev.Time.IsZero() {
			if s.FirstEvent.IsZero() || ev.Time.Before(s.FirstEvent) {
				s.FirstEvent = ev.Time
			}
			if s.LastEvent.IsZero() || ev.Time.After(s.LastEvent) {
				s.LastEvent = ev.Time
			}
			dayCounts[ev.Time.UTC().Format("2006-01-02")]++
		}

		if ev.Enforced {
			s.EnforcedEvents++
			switch ev.Outcome {
			case "blocked":
				s.Blocked++
			case "redacted":
				s.Redacted++
			}
		} else {
			s.DryRunEvents++
			switch ev.Action {
			case policy.ActionBlock:
				s.WouldBlock++
			case policy.ActionRedact:
				s.WouldRedact++
			case policy.ActionWarn:
				s.WouldWarn++
			case policy.ActionLog:
				s.WouldLog++
			}
		}

		agent := ev.Agent
		if agent == "" {
			if strings.HasPrefix(ev.Surface, "gateway") {
				agent = "gateway"
			} else {
				agent = "unspecified"
			}
		}
		agentCounts[agent]++

		surface := ev.Surface
		if surface == "" {
			surface = "unspecified"
		}
		surfaceCounts[surface]++
		if strings.HasPrefix(surface, "mcp") {
			hasMCP = true
		}

		for _, id := range ev.RuleIDs {
			rb, ok := ruleMap[id]
			if !ok {
				rb = &RuleBucket{RuleID: id}
				ruleMap[id] = rb
			}
			rb.Events++
			rb.Matches += ev.Matches
			if ev.Enforced {
				rb.EnforcedEvents++
			} else {
				rb.DryRunEvents++
			}
			if (strings.HasPrefix(id, "self-protection") || strings.Contains(id, "self_protection")) && !seenSelfProt[id] {
				seenSelfProt[id] = true
				selfProtRules = append(selfProtRules, id)
			}
		}
	}

	s.ByAgent = sortBucketsDesc(agentCounts, s.TotalEvents)
	s.BySurface = sortBucketsDesc(surfaceCounts, s.TotalEvents)

	for _, rb := range ruleMap {
		if s.TotalEvents > 0 {
			rb.Pct = pct(rb.Events, s.TotalEvents)
		}
		s.ByRule = append(s.ByRule, *rb)
	}
	sort.Slice(s.ByRule, func(i, j int) bool {
		if s.ByRule[i].Events != s.ByRule[j].Events {
			return s.ByRule[i].Events > s.ByRule[j].Events
		}
		return s.ByRule[i].RuleID < s.ByRule[j].RuleID
	})

	for day, c := range dayCounts {
		s.ByDay = append(s.ByDay, Bucket{Key: day, Count: c, Pct: pct(c, s.TotalEvents)})
	}
	sort.Slice(s.ByDay, func(i, j int) bool { return s.ByDay[i].Key < s.ByDay[j].Key })

	sort.Strings(selfProtRules)
	s.Recommendations = buildRecommendations(s, hasMCP, selfProtRules)
	return s
}

func sortBucketsDesc(counts map[string]int, total int) []Bucket {
	out := make([]Bucket, 0, len(counts))
	for k, c := range counts {
		out = append(out, Bucket{Key: k, Count: c, Pct: pct(c, total)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func pct(part, total int) float64 {
	if total <= 0 {
		return 0
	}
	return float64(part) * 100.0 / float64(total)
}

func buildRecommendations(s *Summary, hasMCP bool, selfProtRules []string) []string {
	if s.TotalEvents == 0 {
		return []string{"No sensitive-data events recorded in this period."}
	}
	var recs []string
	if s.DryRunEvents > 0 && s.WouldBlock > 0 {
		recs = append(recs, fmt.Sprintf("Switch to mode: enforce once allowlists are tuned — %d dry-run events would have been blocked.", s.WouldBlock))
	}
	for _, rb := range s.ByRule {
		if rb.Events >= 5 && rb.Pct >= 40.0 {
			recs = append(recs, fmt.Sprintf("Review high-volume rule %q (%d events, %.1f%%) for potential allowlist tuning before enforcing.", rb.RuleID, rb.Events, rb.Pct))
		}
	}
	if len(selfProtRules) > 0 {
		recs = append(recs, fmt.Sprintf("Investigate guardrail tampering attempts (%s) and consider MDM/enterprise-managed hooks.", strings.Join(selfProtRules, ", ")))
	}
	if hasMCP {
		recs = append(recs, "MCP tool calls triggered findings — keep scainer mcp-proxy enabled on database/SaaS MCP servers.")
	}
	if len(recs) == 0 {
		recs = append(recs, "Policy enforcement is operating cleanly with balanced rule distribution.")
	}
	return recs
}
