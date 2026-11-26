// Package detect finds sensitive spans in text.
package detect

import (
	"regexp"
	"strings"
)

// Finding is a span of text flagged by a detector. It never carries the
// matched value, so findings are safe to log.
type Finding struct {
	RuleID     string
	Start, End int // byte offsets into the scanned text
}

// Detector finds sensitive spans in text. Implementations must be safe for
// concurrent use.
type Detector interface {
	ID() string
	Detect(text string) []Finding
}

// Regex is a Detector backed by a regular expression (RE2 syntax, so no
// catastrophic backtracking).
type Regex struct {
	id string
	re *regexp.Regexp
}

func NewRegex(id, pattern string) (*Regex, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	return &Regex{id: id, re: re}, nil
}

func (r *Regex) ID() string { return r.id }

func (r *Regex) Detect(text string) []Finding {
	idx := r.re.FindAllStringIndex(text, -1)
	out := make([]Finding, 0, len(idx))
	for _, m := range idx {
		out = append(out, Finding{RuleID: r.id, Start: m[0], End: m[1]})
	}
	return out
}

// NewKeywords returns a case-insensitive detector for a list of literal
// keywords (client names, project code names, ...).
func NewKeywords(id string, keywords []string) (*Regex, error) {
	quoted := make([]string, 0, len(keywords))
	for _, k := range keywords {
		if k = strings.TrimSpace(k); k != "" {
			quoted = append(quoted, regexp.QuoteMeta(k))
		}
	}
	return NewRegex(id, "(?i)("+strings.Join(quoted, "|")+")")
}
