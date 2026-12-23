package codex

import (
	"testing"

	"github.com/BurntSushi/toml"

	"scainer/internal/policy"
)

func TestGeneratedTOMLContracts(t *testing.T) {
	hookCmd := `"C:\Program Files\scainer\scainer.exe" hook codex -policy "C:\Users\dev\my policy.yaml"`
	cfgStr := GenerateConfig(&policy.Policy{Mode: policy.ModeEnforce}, "http://127.0.0.1:8787", hookCmd)

	var cfg struct {
		OpenAIBaseURL string `toml:"openai_base_url"`
		Features      struct {
			Hooks bool `toml:"hooks"`
		} `toml:"features"`
		Hooks struct {
			PreToolUse []struct {
				Matcher string `toml:"matcher"`
				Hooks   []struct {
					Type    string `toml:"type"`
					Command string `toml:"command"`
				} `toml:"hooks"`
			} `toml:"PreToolUse"`
		} `toml:"hooks"`
	}
	if err := toml.Unmarshal([]byte(cfgStr), &cfg); err != nil {
		t.Fatalf("invalid generated Codex config TOML: %v\n%s", err, cfgStr)
	}
	if cfg.OpenAIBaseURL != "http://127.0.0.1:8787/v1" {
		t.Fatalf("unexpected openai_base_url: %q", cfg.OpenAIBaseURL)
	}
	if !cfg.Features.Hooks {
		t.Fatal("expected features.hooks=true")
	}
	if len(cfg.Hooks.PreToolUse) == 0 || len(cfg.Hooks.PreToolUse[0].Hooks) == 0 || cfg.Hooks.PreToolUse[0].Hooks[0].Command != hookCmd+" || exit 2" {
		t.Fatalf("unexpected PreToolUse hooks: %+v", cfg.Hooks.PreToolUse)
	}

	p, err := policy.Parse([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	reqStr := GenerateRequirements(p, RequirementsOptions{RequireAPILogin: true})

	var req struct {
		AllowedLoginMethods []string `toml:"allowed_login_methods"`
		Features            struct {
			Hooks bool `toml:"hooks"`
		} `toml:"features"`
	}
	if err := toml.Unmarshal([]byte(reqStr), &req); err != nil {
		t.Fatalf("invalid generated requirements TOML: %v\n%s", err, reqStr)
	}
	if len(req.AllowedLoginMethods) != 1 || req.AllowedLoginMethods[0] != "api" {
		t.Fatalf("unexpected allowed_login_methods: %v", req.AllowedLoginMethods)
	}
	if !req.Features.Hooks {
		t.Fatal("expected features.hooks=true in requirements")
	}
}
