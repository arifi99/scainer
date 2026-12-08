// Package engine applies a policy to text: it runs detectors, picks the
// strongest action, and produces a redacted copy when needed.
package engine

import (
	"regexp"
	"sort"
	"strings"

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

type compiledAllowlist struct {
	stopwords []string
	regexes   []*regexp.Regexp
}

func compileAllowlist(a policy.Allowlist) (compiledAllowlist, error) {
	ca := compiledAllowlist{stopwords: a.Stopwords}
	for _, pat := range a.Regexes {
		re, err := regexp.Compile(pat)
		if err != nil {
			return compiledAllowlist{}, err
		}
		ca.regexes = append(ca.regexes, re)
	}
	return ca, nil
}

func (ca compiledAllowlist) allows(val string) bool {
	if detect.HasStopword(val, ca.stopwords) {
		return true
	}
	for _, re := range ca.regexes {
		if re.MatchString(val) {
			return true
		}
	}
	return false
}

type compiled struct {
	det    detect.Detector
	action string
	allow  compiledAllowlist
}

type Engine struct {
	rules             []compiled // text surfaces: prompts, file content, gateway bodies
	toolRules         []compiled // tool and shell input: rules plus self-protection
	enforced          bool
	redactionMode     string
	restoreInResponse bool
	allowInlineIgnore bool
	globalAllow       compiledAllowlist
}

// New compiles a validated policy into an Engine.
func New(p *policy.Policy) (*Engine, error) {
	globalAllow, err := compileAllowlist(p.Allowlist)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		enforced:          p.Mode == policy.ModeEnforce,
		redactionMode:     p.Redaction.Mode,
		restoreInResponse: p.Redaction.RestoreInResponse,
		allowInlineIgnore: p.InlineIgnoreAllowed(),
		globalAllow:       globalAllow,
	}

	if p.BuiltinSecrets != "off" {
		for _, d := range detect.BuiltinSecrets() {
			e.rules = append(e.rules, compiled{det: d, action: p.BuiltinSecrets})
		}
	}
	if p.BuiltinPII != "off" {
		for _, d := range detect.BuiltinPII() {
			e.rules = append(e.rules, compiled{det: d, action: p.BuiltinPII})
		}
	}
	for _, r := range p.Rules {
		var (
			d   detect.Detector
			err error
		)
		switch r.Type {
		case policy.TypeRegex:
			if r.MinEntropy > 0 {
				d, err = detect.NewValidatedRegex(detect.ValidatedRegexConfig{
					ID:         r.ID,
					Pattern:    r.Pattern,
					MinEntropy: r.MinEntropy,
				})
			} else {
				d, err = detect.NewRegex(r.ID, r.Pattern)
			}
		case policy.TypeKeywords:
			d, err = detect.NewKeywords(r.ID, r.Keywords)
		}
		if err != nil {
			return nil, err
		}
		ruleAllow, err := compileAllowlist(r.Allowlist)
		if err != nil {
			return nil, err
		}
		e.rules = append(e.rules, compiled{det: d, action: r.Action, allow: ruleAllow})
	}

	e.toolRules = append(e.toolRules, e.rules...)
	if p.SelfProtection != "off" {
		for _, d := range detect.SelfProtection(p.ProtectedFiles) {
			e.toolRules = append(e.toolRules, compiled{det: d, action: p.SelfProtection})
		}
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

// RedactionMode returns the configured redaction mode ("static" or "placeholder").
func (e *Engine) RedactionMode() string { return e.redactionMode }

// RestoreInResponse reports whether placeholder tokens should be restored in
// gateway responses.
func (e *Engine) RestoreInResponse() bool { return e.restoreInResponse }

// Scan runs the policy rules over text (prompts, file content, API bodies).
func (e *Engine) Scan(text string) Result { return e.ScanWithVault(text, nil) }

// ScanWithVault runs the policy rules over text using vault for placeholder
// redaction when configured. If vault is nil and redaction.mode is
// "placeholder", an ephemeral per-call vault is used.
func (e *Engine) ScanWithVault(text string, vault *Vault) Result {
	if vault == nil && e.redactionMode == policy.RedactionPlaceholder {
		vault = NewVault()
	}
	return e.scan(text, e.rules, vault)
}

// ScanTool is Scan plus self-protection. Use it for shell commands and tool
// input, where touching an agent's guardrail files is the threat.
func (e *Engine) ScanTool(text string) Result { return e.scan(text, e.toolRules, nil) }

func (e *Engine) scan(text string, rules []compiled, vault *Vault) Result {
	res := Result{Enforced: e.enforced, Redacted: text}
	for _, r := range rules {
		for _, f := range r.det.Detect(text) {
			if e.allowInlineIgnore && lineHasIgnoreMarker(text, f.Start) {
				continue
			}
			val := text[f.Start:f.End]
			if e.globalAllow.allows(val) || r.allow.allows(val) {
				continue
			}
			res.Matches = append(res.Matches, Match{RuleID: f.RuleID, Action: r.action, Start: f.Start, End: f.End})
			if rank(r.action) > rank(res.Action) {
				res.Action = r.action
			}
		}
	}
	if len(res.Matches) > 0 {
		res.Redacted = redact(text, res.Matches, vault)
	}
	return res
}

func lineHasIgnoreMarker(text string, pos int) bool {
	if pos < 0 || pos > len(text) {
		return false
	}
	start := strings.LastIndexByte(text[:pos], '\n')
	if start == -1 {
		start = 0
	} else {
		start++
	}
	end := strings.IndexByte(text[pos:], '\n')
	if end == -1 {
		end = len(text)
	} else {
		end += pos
	}
	return strings.Contains(strings.ToLower(text[start:end]), "scainer:ignore")
}

// redact replaces the spans of redact-action matches. Overlapping spans are
// merged so no fragment of a matched value is left behind.
func redact(text string, ms []Match, vault *Vault) string {
	var spans []Match
	for _, m := range ms {
		if m.Action == policy.ActionRedact {
			spans = append(spans, m)
		}
	}
	if len(spans) == 0 {
		return text
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].Start != spans[j].Start {
			return spans[i].Start < spans[j].Start
		}
		return spans[i].End > spans[j].End
	})

	type mergedSpan struct {
		start, end int
		ruleID     string
	}
	var merged []mergedSpan
	for _, m := range spans {
		if len(merged) == 0 || m.Start >= merged[len(merged)-1].end {
			merged = append(merged, mergedSpan{start: m.Start, end: m.End, ruleID: m.RuleID})
		} else if m.End > merged[len(merged)-1].end {
			merged[len(merged)-1].end = m.End
		}
	}

	out := make([]byte, 0, len(text))
	pos := 0
	for _, m := range merged {
		out = append(out, text[pos:m.start]...)
		if vault != nil {
			out = append(out, vault.Placeholder(m.ruleID, text[m.start:m.end])...)
		} else {
			out = append(out, "[REDACTED:"+m.ruleID+"]"...)
		}
		pos = m.end
	}
	out = append(out, text[pos:]...)
	return string(out)
}
