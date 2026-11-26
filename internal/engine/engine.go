// Package engine applies a policy to text: it runs detectors, picks the
// strongest action, and produces a redacted copy when needed.
package engine

import (
	"sort"

	"scainer/internal/detect"
	"scainer/internal/policy"
)

type Match struct {
	RuleID     string
	Action     string
	Start, End int
}

type Result struct {
	// Action is the strongest action among matches, or "" when clean.
	Action string
	// Enforced is false in dry-run mode: callers must audit but not act.
	Enforced bool
	Matches  []Match
	// Redacted is the text with every redact-action match replaced. Equal to
	// the input when nothing needs redaction.
	Redacted string
}

// Clean reports whether nothing matched.
func (r Result) Clean() bool { return len(r.Matches) == 0 }

// RuleIDs returns the distinct rule IDs that matched, sorted.
func (r Result) RuleIDs() []string {
	set := map[string]struct{}{}
	for _, m := range r.Matches {
		set[m.RuleID] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

type compiled struct {
	det    detect.Detector
	action string
}

type Engine struct {
	rules    []compiled
	enforced bool
}

// New compiles a validated policy into an Engine.
func New(p *policy.Policy) (*Engine, error) {
	e := &Engine{enforced: p.Mode == policy.ModeEnforce}

	if p.BuiltinSecrets != "off" {
		for _, d := range detect.BuiltinSecrets() {
			e.rules = append(e.rules, compiled{det: d, action: p.BuiltinSecrets})
		}
	}
	for _, r := range p.Rules {
		var (
			d   detect.Detector
			err error
		)
		switch r.Type {
		case policy.TypeRegex:
			d, err = detect.NewRegex(r.ID, r.Pattern)
		case policy.TypeKeywords:
			d, err = detect.NewKeywords(r.ID, r.Keywords)
		}
		if err != nil {
			return nil, err
		}
		e.rules = append(e.rules, compiled{det: d, action: r.Action})
	}
	return e, nil
}

func rank(action string) int {
	switch action {
	case policy.ActionBlock:
		return 4
	case policy.ActionRedact:
		return 3
	case policy.ActionWarn:
		return 2
	case policy.ActionLog:
		return 1
	}
	return 0
}

// Scan runs every detector over text.
func (e *Engine) Scan(text string) Result {
	res := Result{Enforced: e.enforced, Redacted: text}
	for _, r := range e.rules {
		for _, f := range r.det.Detect(text) {
			res.Matches = append(res.Matches, Match{RuleID: f.RuleID, Action: r.action, Start: f.Start, End: f.End})
			if rank(r.action) > rank(res.Action) {
				res.Action = r.action
			}
		}
	}
	if len(res.Matches) > 0 {
		res.Redacted = redact(text, res.Matches)
	}
	return res
}

// redact replaces the spans of redact-action matches. Overlapping spans are
// merged so no fragment of a matched value is left behind.
func redact(text string, ms []Match) string {
	var spans []Match
	for _, m := range ms {
		if m.Action == policy.ActionRedact {
			spans = append(spans, m)
		}
	}
	if len(spans) == 0 {
		return text
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].Start < spans[j].Start })

	out := make([]byte, 0, len(text))
	pos := 0
	for _, m := range spans {
		if m.Start < pos { // overlaps an earlier span
			if m.End > pos {
				pos = m.End
			}
			continue
		}
		out = append(out, text[pos:m.Start]...)
		out = append(out, "[REDACTED:"+m.RuleID+"]"...)
		pos = m.End
	}
	out = append(out, text[pos:]...)
	return string(out)
}
