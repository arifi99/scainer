package engine

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// PlaceholderPrefix is the fixed prefix for format-preserving redaction tokens.
const PlaceholderPrefix = "SCAINER_REDACT_"

// Vault maps sensitive values to deterministic, format-preserving
// placeholders within a single request/session in memory only. It is never
// persisted to disk or written to audit logs.
type Vault struct {
	mu            sync.Mutex
	toPlaceholder map[string]string
	toOriginal    map[string]string
	counters      map[string]int
}

// NewVault creates an empty in-memory placeholder vault.
func NewVault() *Vault {
	return &Vault{
		toPlaceholder: map[string]string{},
		toOriginal:    map[string]string{},
		counters:      map[string]int{},
	}
}

// Placeholder returns a deterministic placeholder (e.g. SCAINER_REDACT_CLIENT_001)
// for (ruleID, original). Identical (ruleID, original) pairs within the same
// Vault return the same placeholder.
func (v *Vault) Placeholder(ruleID, original string) string {
	label := sanitizeRuleLabel(ruleID)
	key := label + "\x00" + original

	v.mu.Lock()
	defer v.mu.Unlock()

	if p, ok := v.toPlaceholder[key]; ok {
		return p
	}
	v.counters[label]++
	p := fmt.Sprintf("%s%s_%03d", PlaceholderPrefix, label, v.counters[label])
	v.toPlaceholder[key] = p
	v.toOriginal[p] = original
	return p
}

// Len returns the number of distinct placeholders stored in the vault.
func (v *Vault) Len() int {
	if v == nil {
		return 0
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.toOriginal)
}

// Restore replaces all vaulted placeholders in text with their original values.
func (v *Vault) Restore(text string) string {
	if v == nil || !strings.Contains(text, PlaceholderPrefix) {
		return text
	}
	v.mu.Lock()
	if len(v.toOriginal) == 0 {
		v.mu.Unlock()
		return text
	}
	pairs := make([]string, 0, len(v.toOriginal)*2)
	keys := make([]string, 0, len(v.toOriginal))
	for k := range v.toOriginal {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		pairs = append(pairs, k, v.toOriginal[k])
	}
	v.mu.Unlock()

	return strings.NewReplacer(pairs...).Replace(text)
}

// SplitIncompletePlaceholder splits s into (safe, holdback) when s ends with
// a trailing token that could be an incomplete placeholder split across SSE
// chunks (either a prefix of PlaceholderPrefix like "SCAINER_RED" or a token
// starting with PlaceholderPrefix that hasn't finished yet).
func (v *Vault) SplitIncompletePlaceholder(s string) (safe, holdback string) {
	if s == "" {
		return "", ""
	}
	// Find trailing [A-Z0-9_] token.
	idx := len(s)
	for idx > 0 {
		c := s[idx-1]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			idx--
		} else {
			break
		}
	}
	if idx == len(s) {
		return s, ""
	}
	tail := s[idx:]
	if len(tail) > 80 {
		return s, ""
	}
	if len(tail) < len(PlaceholderPrefix) && strings.HasPrefix(PlaceholderPrefix, tail) {
		return s[:idx], tail
	}
	if strings.HasPrefix(tail, PlaceholderPrefix) {
		// If tail is already an exact known placeholder, no need to hold back.
		v.mu.Lock()
		_, exact := v.toOriginal[tail]
		v.mu.Unlock()
		if !exact {
			return s[:idx], tail
		}
	}
	return s, ""
}

func sanitizeRuleLabel(ruleID string) string {
	s := strings.TrimPrefix(ruleID, "builtin/")
	var b strings.Builder
	prevUnderscore := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c - 'a' + 'A')
			prevUnderscore = false
		case (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'):
			b.WriteByte(c)
			prevUnderscore = false
		default:
			if !prevUnderscore && b.Len() > 0 {
				b.WriteByte('_')
				prevUnderscore = true
			}
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "SECRET"
	}
	return out
}
