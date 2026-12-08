package mcpproxy

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"sort"
	"strings"
)

// WrapMCPConfig rewrites stdio entries under "mcpServers" in a Cursor
// (.cursor/mcp.json) or Claude Code (.mcp.json) config to run through
// `scainer mcp-proxy`. Remote url-only servers and already-wrapped entries
// are left untouched, and all unknown fields (env, headers, etc.) are preserved.
func WrapMCPConfig(raw []byte, binPath, policyPath string) ([]byte, int, error) {
	if strings.TrimSpace(binPath) == "" {
		binPath = "scainer"
	}
	root, ok := decodeJSONObject(raw)
	if !ok {
		return nil, 0, errors.New("mcpproxy: config must be a JSON object")
	}

	servers, ok := root["mcpServers"].(map[string]any)
	if !ok || len(servers) == 0 {
		out, err := json.MarshalIndent(root, "", "  ")
		if err != nil {
			return nil, 0, err
		}
		return append(out, '\n'), 0, nil
	}

	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	wrappedCount := 0
	for _, name := range names {
		entry, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		origCmd, _ := entry["command"].(string)
		if strings.TrimSpace(origCmd) == "" {
			continue // remote url-only MCP server
		}

		var origArgs []string
		if rawArgs, ok := entry["args"].([]any); ok {
			for _, a := range rawArgs {
				if s, ok := a.(string); ok {
					origArgs = append(origArgs, s)
				}
			}
		}

		base := strings.ToLower(filepath.Base(origCmd))
		if (base == "scainer" || base == "scainer.exe") && len(origArgs) > 0 && origArgs[0] == "mcp-proxy" {
			continue // already wrapped
		}

		newArgs := []string{"mcp-proxy", "-policy", policyPath, "-name", name, "--", origCmd}
		newArgs = append(newArgs, origArgs...)

		entry["command"] = binPath
		entry["args"] = newArgs
		wrappedCount++
	}

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, 0, err
	}
	return append(out, '\n'), wrappedCount, nil
}
