package detect

import (
	"regexp"
	"strings"
)

// SelfProtection returns a detector that flags text mentioning the files that
// configure agent guardrails (hooks, settings, Codex config and requirements).
//
// It is meant for tool and shell input only, not for prompts: a prompt that
// says "explain .cursor/hooks.json" is harmless, a shell command that removes
// it is not. Matching is by mention, which over-blocks harmless reads of those
// files but cannot be dodged by choosing a different shell verb.
//
// extra adds literal path fragments (for example the scainer policy path).
func SelfProtection(extra []string) []Detector {
	sep := `[/\\]`
	parts := []string{
		`\.cursor` + sep + `hooks`,
		`\.claude` + sep + `settings`,
		`\.codex` + sep + `(?:config|hooks|requirements)`,
		sep + `etc` + sep + `(?:codex|cursor)` + sep,
		`Application Support` + sep + `Cursor` + sep + `hooks`,
		`ProgramData` + sep + `(?:Cursor|OpenAI` + sep + `Codex)` + sep,
	}
	for _, e := range extra {
		if e = strings.TrimSpace(e); e != "" {
			parts = append(parts, strings.ReplaceAll(regexp.QuoteMeta(e), "/", sep))
		}
	}
	re, err := NewRegex("builtin/self-protection", "(?i)(?:"+strings.Join(parts, "|")+")")
	if err != nil {
		panic("detect: bad self-protection pattern: " + err.Error())
	}
	return []Detector{re}
}
