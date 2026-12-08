package mcpproxy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWrapMCPConfigPreservesFieldsAndSkipsRemote(t *testing.T) {
	raw := []byte(`{
  "extraTopLevel": true,
  "mcpServers": {
    "postgres": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-postgres", "postgres://localhost/db"],
      "env": {"PGSSLMODE": "require"}
    },
    "filesystem": {
      "command": "mcp-fs",
      "args": ["/workspace"]
    },
    "remote-sse": {
      "url": "https://mcp.example.com/sse",
      "headers": {"Authorization": "Bearer xyz"}
    }
  }
}`)

	wrapped, count, err := WrapMCPConfig(raw, "/usr/local/bin/scainer", "/etc/scainer/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("want 2 wrapped servers, got %d", count)
	}

	var parsed map[string]any
	if err := json.Unmarshal(wrapped, &parsed); err != nil {
		t.Fatalf("invalid wrapped JSON: %v", err)
	}
	if parsed["extraTopLevel"] != true {
		t.Fatal("lost extraTopLevel field")
	}

	servers := parsed["mcpServers"].(map[string]any)
	pg := servers["postgres"].(map[string]any)
	if pg["command"] != "/usr/local/bin/scainer" {
		t.Fatalf("unexpected postgres command: %v", pg["command"])
	}
	env := pg["env"].(map[string]any)
	if env["PGSSLMODE"] != "require" {
		t.Fatalf("lost env field: %v", env)
	}
	args := pg["args"].([]any)
	gotArgs := make([]string, len(args))
	for i, a := range args {
		gotArgs[i] = a.(string)
	}
	wantPrefix := "mcp-proxy -policy /etc/scainer/policy.yaml -name postgres -- npx -y @modelcontextprotocol/server-postgres postgres://localhost/db"
	if strings.Join(gotArgs, " ") != wantPrefix {
		t.Fatalf("args = %q, want %q", strings.Join(gotArgs, " "), wantPrefix)
	}

	remote := servers["remote-sse"].(map[string]any)
	if remote["url"] != "https://mcp.example.com/sse" {
		t.Fatalf("remote server modified: %v", remote)
	}
}

func TestWrapMCPConfigIdempotent(t *testing.T) {
	raw := []byte(`{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"]
    }
  }
}`)
	first, c1, err := WrapMCPConfig(raw, "scainer", "/tmp/policy.yaml")
	if err != nil || c1 != 1 {
		t.Fatalf("first wrap failed: count=%d err=%v", c1, err)
	}
	second, c2, err := WrapMCPConfig(first, "scainer", "/tmp/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c2 != 0 {
		t.Fatalf("expected second wrap to be idempotent (0 changes), got %d", c2)
	}
	if string(first) != string(second) {
		t.Fatalf("second wrap mutated output:\n%s\nvs\n%s", first, second)
	}
}
