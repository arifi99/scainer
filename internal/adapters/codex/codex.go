// Package codex generates Codex configuration from the scainer policy.
//
// Sources: OpenAI Codex docs (config reference, advanced configuration,
// managed configuration). Several points are NOT confirmed and are called out
// in the generated files and in docs/spikes/codex-cursor.md:
//   - requirements.toml cannot pin model_provider or the base URL, so routing
//     through the gateway is advisory: a user can edit their own config.
//   - Whether openai_base_url applies under ChatGPT-account login.
//   - The Codex hook payload and blocking semantics (we assume the same shape
//     and exit code 2 as Claude Code; test before relying on it).
package codex

import (
	"fmt"
	"strings"

	"scainer/internal/adapters/claudecode"
	"scainer/internal/policy"
)

// GenerateConfig returns a user-level config.toml fragment: gateway routing
// and a PreToolUse hook. Merge it into ~/.codex/config.toml. Provider keys are
// ignored in a project-level .codex/config.toml.
func GenerateConfig(p *policy.Policy, gatewayURL, hookCommand string) string {
	base := strings.TrimSuffix(strings.TrimRight(gatewayURL, "/"), "/v1")

	var b strings.Builder
	b.WriteString(`# scainer: user-level Codex config. Merge into ~/.codex/config.toml.
# Provider keys are ignored in a project-level .codex/config.toml.
#
# UNVERIFIED (test on one machine first):
#  - Whether openai_base_url applies when signed in with a ChatGPT account.
#  - The Codex hook payload and blocking behavior (assumed to match Claude
#    Code: JSON on stdin, exit code 2 blocks).
# Users can edit this file; requirements.toml cannot pin the base URL, so
# gateway routing is advisory for Codex.

`)
	fmt.Fprintf(&b, "openai_base_url = %s\n\n", tomlQuote(base+"/v1"))
	b.WriteString("[features]\nhooks = true\n\n")
	b.WriteString("[[hooks.PreToolUse]]\nmatcher = \".*\"\n\n")
	b.WriteString("[[hooks.PreToolUse.hooks]]\ntype = \"command\"\n")
	fmt.Fprintf(&b, "command = %s\n", tomlQuote(claudecode.FailClosed(p, hookCommand)))
	return b.String()
}

// RequirementsOptions tunes GenerateRequirements.
type RequirementsOptions struct {
	// RequireAPILogin restricts login to API keys. Gateway routing is only
	// known to apply with API-key auth, but this also blocks ChatGPT login for
	// every user: a policy decision, so it is opt-in.
	RequireAPILogin bool
}

// GenerateRequirements returns an admin requirements.toml. Deploy to
// /etc/codex/requirements.toml (Unix) or via macOS MDM. Users cannot override
// requirements. Keep it small: a wrong key may make Codex reject the file.
func GenerateRequirements(p *policy.Policy, opts RequirementsOptions) string {
	var b strings.Builder
	b.WriteString(`# scainer: Codex admin requirements.
# Deploy to /etc/codex/requirements.toml (Unix) or %ProgramData%\OpenAI\Codex\requirements.toml.
# Cloud-managed policy is best-effort; use the local file for strict enforcement.
# Validate the schema against the current Codex config reference and test on
# one machine before fleet rollout.

`)
	if opts.RequireAPILogin {
		b.WriteString("allowed_login_methods = [\"api\"]\n\n")
	}
	b.WriteString("# Keep hooks enabled so users cannot switch them off.\n[features]\nhooks = true\n")

	if len(p.BlockedPaths) > 0 {
		b.WriteString(`
# Blocked paths. Schema NOT verified end to end (docs mention
# [permissions.filesystem] deny_read with absolute paths or globs).
# Uncomment after testing.
# [permissions.filesystem]
# deny_read = [
`)
		for _, path := range p.BlockedPaths {
			fmt.Fprintf(&b, "#   %s,\n", tomlQuote(globPath(path)))
		}
		b.WriteString("# ]\n")
	}
	return b.String()
}

// globPath turns a project-relative pattern into one that matches at any
// depth. Absolute, home, and ** patterns pass through.
func globPath(p string) string {
	p = strings.TrimPrefix(p, "./")
	for _, prefix := range []string{"/", "~", "**"} {
		if strings.HasPrefix(p, prefix) {
			return p
		}
	}
	return "**/" + p
}

// tomlQuote returns s as a TOML basic string.
func tomlQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
