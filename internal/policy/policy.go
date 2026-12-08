// Package policy defines the single policy file that every enforcement
// surface (gateway, agent hooks, generated agent configs) is compiled from.
package policy

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"

	"gopkg.in/yaml.v3"
)

// Modes.
const (
	ModeEnforce = "enforce"
	ModeDryRun  = "dry-run" // detect and audit, never block or rewrite
)

// Actions, weakest to strongest.
const (
	ActionLog    = "log"
	ActionWarn   = "warn"
	ActionRedact = "redact"
	ActionBlock  = "block"
)

// Rule types.
const (
	TypeRegex    = "regex"
	TypeKeywords = "keywords"
)

// Redaction modes.
const (
	RedactionStatic      = "static"
	RedactionPlaceholder = "placeholder"
)

type Policy struct {
	Version int    `yaml:"version"`
	Mode    string `yaml:"mode"`

	// BuiltinSecrets sets the action for the built-in secret detectors
	// (cloud keys, tokens, private keys, ...). "off" disables them.
	BuiltinSecrets string `yaml:"builtin_secrets"`
	// BuiltinPII sets the action for local PII detectors (credit cards, SSNs,
	// IBANs, emails, phones). Default "off".
	BuiltinPII string `yaml:"builtin_pii"`
	// AllowInlineIgnore controls whether "scainer:ignore" comments on the same
	// line suppress findings. Defaults to true when omitted.
	AllowInlineIgnore *bool     `yaml:"allow_inline_ignore"`
	Allowlist         Allowlist `yaml:"allowlist"`

	// SelfProtection is the action for shell commands and tool calls that
	// mention agent guardrail files (hooks.json, settings, Codex config).
	// One of: off | log | warn | block. Default block.
	SelfProtection string `yaml:"self_protection"`
	// ProtectedFiles adds literal path fragments to the self-protection set,
	// for example the path of this policy file.
	ProtectedFiles []string `yaml:"protected_files"`

	Rules        []Rule    `yaml:"rules"`
	BlockedPaths []string  `yaml:"blocked_paths"`
	Redaction    Redaction `yaml:"redaction"`
	MCP          MCP       `yaml:"mcp"`
	Gateway      Gateway   `yaml:"gateway"`
	Audit        Audit     `yaml:"audit"`
}

type MCP struct {
	AllowedServers []string `yaml:"allowed_servers"`
	BlockedServers []string `yaml:"blocked_servers"`
	BlockedTools   []string `yaml:"blocked_tools"`
}

type Redaction struct {
	Mode              string `yaml:"mode"`                // "static" (default) | "placeholder"
	RestoreInResponse bool   `yaml:"restore_in_response"` // restore placeholders in gateway responses
}

type Allowlist struct {
	Stopwords []string `yaml:"stopwords"`
	Regexes   []string `yaml:"regexes"`
}

type Rule struct {
	ID         string    `yaml:"id"`
	Type       string    `yaml:"type"`
	Pattern    string    `yaml:"pattern"`     // type=regex
	Keywords   []string  `yaml:"keywords"`    // type=keywords
	Action     string    `yaml:"action"`
	Severity   string    `yaml:"severity"`    // optional: low | medium | high | critical
	Tags       []string  `yaml:"tags"`        // optional metadata tags
	MinEntropy float64   `yaml:"min_entropy"` // optional Shannon entropy threshold
	Allowlist  Allowlist `yaml:"allowlist"`
}

type Gateway struct {
	Listen string  `yaml:"listen"`
	Routes []Route `yaml:"routes"`
}

type Route struct {
	Prefix   string `yaml:"prefix"`
	Upstream string `yaml:"upstream"`
}

type Audit struct {
	// Path of the JSONL audit log. Empty means stderr.
	Path string `yaml:"path"`
}

// Load reads and validates a policy file.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	return Parse(b)
}

// Parse decodes and validates policy YAML. Unknown fields are rejected so
// typos do not silently disable a rule.
func Parse(b []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(bytesReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	p.applyDefaults()
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) applyDefaults() {
	if p.Mode == "" {
		p.Mode = ModeEnforce
	}
	if p.BuiltinSecrets == "" {
		p.BuiltinSecrets = ActionBlock
	}
	if p.BuiltinPII == "" {
		p.BuiltinPII = "off"
	}
	if p.SelfProtection == "" {
		p.SelfProtection = ActionBlock
	}
	if p.Gateway.Listen == "" {
		p.Gateway.Listen = "127.0.0.1:8787"
	}
	if p.Redaction.Mode == "" {
		p.Redaction.Mode = RedactionStatic
	}
}

// InlineIgnoreAllowed reports whether inline "scainer:ignore" markers are
// permitted to suppress findings on that line (default true).
func (p *Policy) InlineIgnoreAllowed() bool {
	return p.AllowInlineIgnore == nil || *p.AllowInlineIgnore
}

func validSeverity(s string) bool {
	switch s {
	case "", "low", "medium", "high", "critical":
		return true
	}
	return false
}

func validateAllowlist(scope string, a Allowlist) error {
	for i, pat := range a.Regexes {
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("policy: %s allowlist.regexes[%d]: bad pattern: %w", scope, i, err)
		}
	}
	return nil
}

func validAction(a string) bool {
	switch a {
	case ActionLog, ActionWarn, ActionRedact, ActionBlock:
		return true
	}
	return false
}

// Validate checks the policy for errors.
func (p *Policy) Validate() error {
	if p.Version != 1 {
		return fmt.Errorf("policy: unsupported version %d (want 1)", p.Version)
	}
	if p.Mode != ModeEnforce && p.Mode != ModeDryRun {
		return fmt.Errorf("policy: mode must be %q or %q, got %q", ModeEnforce, ModeDryRun, p.Mode)
	}
	if p.BuiltinSecrets != "off" && !validAction(p.BuiltinSecrets) {
		return fmt.Errorf("policy: builtin_secrets must be off, log, warn, redact or block, got %q", p.BuiltinSecrets)
	}
	if p.BuiltinPII != "off" && !validAction(p.BuiltinPII) {
		return fmt.Errorf("policy: builtin_pii must be off, log, warn, redact or block, got %q", p.BuiltinPII)
	}
	if err := validateAllowlist("global", p.Allowlist); err != nil {
		return err
	}
	switch p.SelfProtection {
	case "off", ActionLog, ActionWarn, ActionBlock:
	default:
		return fmt.Errorf("policy: self_protection must be off, log, warn or block, got %q", p.SelfProtection)
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		if r.ID == "" {
			return fmt.Errorf("policy: rules[%d]: id is required", i)
		}
		if seen[r.ID] {
			return fmt.Errorf("policy: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		if !validAction(r.Action) {
			return fmt.Errorf("policy: rule %q: invalid action %q", r.ID, r.Action)
		}
		if !validSeverity(r.Severity) {
			return fmt.Errorf("policy: rule %q: invalid severity %q", r.ID, r.Severity)
		}
		if r.MinEntropy < 0 {
			return fmt.Errorf("policy: rule %q: min_entropy must be >= 0", r.ID)
		}
		if err := validateAllowlist("rule "+r.ID, r.Allowlist); err != nil {
			return err
		}
		switch r.Type {
		case TypeRegex:
			if r.Pattern == "" {
				return fmt.Errorf("policy: rule %q: pattern is required", r.ID)
			}
			if _, err := regexp.Compile(r.Pattern); err != nil {
				return fmt.Errorf("policy: rule %q: bad pattern: %w", r.ID, err)
			}
		case TypeKeywords:
			if len(r.Keywords) == 0 {
				return fmt.Errorf("policy: rule %q: keywords is required", r.ID)
			}
		default:
			return fmt.Errorf("policy: rule %q: type must be %q or %q, got %q", r.ID, TypeRegex, TypeKeywords, r.Type)
		}
	}
	switch p.Redaction.Mode {
	case RedactionStatic, RedactionPlaceholder:
	default:
		return fmt.Errorf("policy: redaction.mode must be %q or %q, got %q", RedactionStatic, RedactionPlaceholder, p.Redaction.Mode)
	}
	if p.Redaction.RestoreInResponse && p.Redaction.Mode != RedactionPlaceholder {
		return fmt.Errorf("policy: redaction.restore_in_response requires redaction.mode: %s", RedactionPlaceholder)
	}
	for i, pat := range p.MCP.BlockedTools {
		if pat == "" {
			return fmt.Errorf("policy: mcp.blocked_tools[%d]: pattern cannot be empty", i)
		}
		if _, err := path.Match(pat, ""); err != nil {
			return fmt.Errorf("policy: mcp.blocked_tools[%d]: bad glob pattern %q: %w", i, pat, err)
		}
	}
	for i, rt := range p.Gateway.Routes {
		if rt.Prefix == "" || rt.Prefix[0] != '/' {
			return fmt.Errorf("policy: gateway.routes[%d]: prefix must start with /", i)
		}
		u, err := url.Parse(rt.Upstream)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("policy: gateway.routes[%d]: invalid upstream %q", i, rt.Upstream)
		}
	}
	return nil
}
