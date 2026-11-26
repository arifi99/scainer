// Package policy defines the single policy file that every enforcement
// surface (gateway, agent hooks, generated agent configs) is compiled from.
package policy

import (
	"fmt"
	"net/url"
	"os"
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

type Policy struct {
	Version int    `yaml:"version"`
	Mode    string `yaml:"mode"`

	// BuiltinSecrets sets the action for the built-in secret detectors
	// (cloud keys, tokens, private keys, ...). "off" disables them.
	BuiltinSecrets string `yaml:"builtin_secrets"`

	Rules        []Rule   `yaml:"rules"`
	BlockedPaths []string `yaml:"blocked_paths"`
	Gateway      Gateway  `yaml:"gateway"`
	Audit        Audit    `yaml:"audit"`
}

type Rule struct {
	ID       string   `yaml:"id"`
	Type     string   `yaml:"type"`
	Pattern  string   `yaml:"pattern"`  // type=regex
	Keywords []string `yaml:"keywords"` // type=keywords
	Action   string   `yaml:"action"`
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
	if p.Gateway.Listen == "" {
		p.Gateway.Listen = "127.0.0.1:8787"
	}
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
