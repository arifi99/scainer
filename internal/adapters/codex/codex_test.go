package codex

import (
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"scainer/internal/policy"
)

func testPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte("version: 1\nblocked_paths: ['.env', 'secrets/**', '**/*.pem']\n"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigIsValidTOML(t *testing.T) {
	out := GenerateConfig(testPolicy(t), "http://127.0.0.1:8787/", "scainer hook codex -policy '/tmp/my policy.yaml'")
	var got map[string]any
	if _, err := toml.Decode(out, &got); err != nil {
		t.Fatalf("invalid TOML: %v\n%s", err, out)
	}
	if got["openai_base_url"] != "http://127.0.0.1:8787/v1" {
		t.Fatalf("openai_base_url = %v", got["openai_base_url"])
	}
	feats, _ := got["features"].(map[string]any)
	if feats["hooks"] != true {
		t.Fatalf("features.hooks = %v", feats["hooks"])
	}
	hooks, _ := got["hooks"].(map[string]any)
	pre, _ := hooks["PreToolUse"].([]map[string]any)
	if len(pre) != 1 || pre[0]["matcher"] != ".*" {
		t.Fatalf("PreToolUse = %#v", hooks["PreToolUse"])
	}
	inner, _ := pre[0]["hooks"].([]map[string]any)
	if len(inner) != 1 || inner[0]["type"] != "command" ||
		inner[0]["command"] != "scainer hook codex -policy '/tmp/my policy.yaml' || exit 2" {
		t.Fatalf("inner hooks = %#v", pre[0]["hooks"])
	}
}

func TestConfigNoDoubleV1(t *testing.T) {
	out := GenerateConfig(testPolicy(t), "http://gw.example/v1", "x")
	if !strings.Contains(out, `openai_base_url = "http://gw.example/v1"`) {
		t.Fatalf("bad base url:\n%s", out)
	}
}

func TestRequirementsValidTOML(t *testing.T) {
	for _, api := range []bool{false, true} {
		out := GenerateRequirements(testPolicy(t), RequirementsOptions{RequireAPILogin: api})
		var got map[string]any
		if _, err := toml.Decode(out, &got); err != nil {
			t.Fatalf("invalid TOML (api=%v): %v\n%s", api, err, out)
		}
		_, has := got["allowed_login_methods"]
		if has != api {
			t.Fatalf("allowed_login_methods present=%v, want %v", has, api)
		}
		if feats, _ := got["features"].(map[string]any); feats["hooks"] != true {
			t.Fatalf("features.hooks not pinned: %v", got["features"])
		}
	}
}

func TestRequirementsDenyReadStaysCommentedOut(t *testing.T) {
	out := GenerateRequirements(testPolicy(t), RequirementsOptions{})
	var got map[string]any
	if _, err := toml.Decode(out, &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["permissions"]; ok {
		t.Fatal("unverified permissions schema must not be active")
	}
	for _, want := range []string{`"**/.env"`, `"**/secrets/**"`, `"**/*.pem"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in:\n%s", want, out)
		}
	}
}

func TestTomlQuote(t *testing.T) {
	in := "a\"b\\c\nd\te\x01"
	var got struct{ V string }
	if _, err := toml.Decode("V = "+tomlQuote(in), &got); err != nil {
		t.Fatal(err)
	}
	if got.V != in {
		t.Fatalf("round trip: got %q want %q", got.V, in)
	}
}
