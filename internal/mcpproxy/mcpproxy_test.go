package mcpproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/policy"
)

func mustInspector(t *testing.T, yaml string, serverName string) (*Inspector, *strings.Builder) {
	t.Helper()
	p, err := policy.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(p)
	if err != nil {
		t.Fatal(err)
	}
	var auditBuf strings.Builder
	return NewInspector(p, eng, audit.NewWriter(&auditBuf), serverName), &auditBuf
}

func TestServerAllowAndBlockLists(t *testing.T) {
	yml := `
version: 1
mode: enforce
mcp:
  allowed_servers: ["filesystem", "github"]
  blocked_servers: ["github"]
`
	inspFS, _ := mustInspector(t, yml, "filesystem")
	if err := inspFS.CheckServer(); err != nil {
		t.Fatalf("expected filesystem allowed, got %v", err)
	}

	inspGH, auditGH := mustInspector(t, yml, "github")
	if err := inspGH.CheckServer(); err == nil {
		t.Fatal("expected blocked_servers to take precedence and deny github")
	}
	if !strings.Contains(auditGH.String(), `"mcp-server-blocked"`) {
		t.Fatalf("missing mcp-server-blocked audit: %s", auditGH.String())
	}

	inspUnknown, auditUnknown := mustInspector(t, yml, "slack")
	if err := inspUnknown.CheckServer(); err == nil {
		t.Fatal("expected unlisted server slack to be denied")
	}
	if !strings.Contains(auditUnknown.String(), `"mcp-server-not-allowed"`) {
		t.Fatalf("missing mcp-server-not-allowed audit: %s", auditUnknown.String())
	}
}

func TestToolDenylistExactServerAndGlob(t *testing.T) {
	insp, auditBuf := mustInspector(t, `
version: 1
mode: enforce
mcp:
  blocked_tools: ["delete_*", "postgres:drop_table"]
`, "postgres")

	d1 := insp.InspectRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_user","arguments":{}}}`))
	if d1.BlockReply == nil || d1.Outcome != "blocked" {
		t.Fatalf("expected glob delete_* to block, got %+v", d1)
	}

	d2 := insp.InspectRequest([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"drop_table","arguments":{}}}`))
	if d2.BlockReply == nil || d2.Outcome != "blocked" {
		t.Fatalf("expected server:tool postgres:drop_table to block, got %+v", d2)
	}

	d3 := insp.InspectRequest([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"select_rows","arguments":{"sql":"SELECT 1"}}}`))
	if d3.BlockReply != nil || d3.Outcome != "clean" {
		t.Fatalf("expected select_rows clean, got %+v", d3)
	}
	if !strings.Contains(auditBuf.String(), `"mcp-tool-blocked"`) {
		t.Fatalf("expected mcp-tool-blocked audit event, got %s", auditBuf.String())
	}
}

func TestStdioProxyBidirectionalBlockAndRedact(t *testing.T) {
	insp, auditBuf := mustInspector(t, `
version: 1
mode: enforce
rules:
  - id: client
    type: keywords
    keywords: ["Acme Corp"]
    action: redact
`, "postgres")

	cInR, cInW := io.Pipe()
	cOutR, cOutW := io.Pipe()
	sInR, sInW := io.Pipe()
	sOutR, sOutW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Mock MCP stdio server: echoes tool args, or returns secret/keyword in tool output.
	secret := "ghp_" + strings.Repeat("m", 36)
	go func() {
		defer sOutW.Close()
		br := bufio.NewReader(sInR)
		for {
			line, err := br.ReadBytes('\n')
			if len(bytes.TrimSpace(line)) > 0 {
				var req map[string]any
				_ = json.Unmarshal(line, &req)
				id := req["id"]
				params, _ := req["params"].(map[string]any)
				name, _ := params["name"].(string)
				args, _ := params["arguments"].(map[string]any)

				var resultText string
				switch name {
				case "echo_args":
					resultText = fmt.Sprintf("arg=%v", args["msg"])
				case "leak_secret":
					resultText = "row_token=" + secret
				case "leak_client":
					resultText = "customer=Acme Corp"
				}
				resp, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"result":  map[string]any{"content": []any{map[string]any{"type": "text", "text": resultText}}},
				})
				_, _ = sOutW.Write(append(resp, '\n'))
			}
			if err != nil {
				return
			}
		}
	}()

	proxyDone := make(chan error, 1)
	go func() {
		proxyDone <- ServeStdio(ctx, insp, cInR, cOutW, sInW, sOutR)
	}()

	clientOut := bufio.NewReader(cOutR)
	sendAndRecv := func(payload string) string {
		_, err := cInW.Write([]byte(payload + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		line, err := clientOut.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return line
	}

	// 1. Secret in tool input is blocked before reaching mock server.
	r1 := sendAndRecv(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo_args","arguments":{"msg":"` + secret + `"}}}`)
	if !strings.Contains(r1, `"code":-32001`) || strings.Contains(r1, secret) {
		t.Fatalf("expected input block (-32001) without secret, got: %s", r1)
	}

	// 2. Keyword in tool input is redacted before reaching mock server.
	r2 := sendAndRecv(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo_args","arguments":{"msg":"Deal for Acme Corp"}}}`)
	if strings.Contains(r2, "Acme Corp") || !strings.Contains(r2, "[REDACTED:client]") {
		t.Fatalf("expected redacted input echoed back, got: %s", r2)
	}

	// 3. Secret in tool output is blocked (-32002) before reaching client.
	r3 := sendAndRecv(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"leak_secret","arguments":{}}}`)
	if !strings.Contains(r3, `"code":-32002`) || strings.Contains(r3, secret) {
		t.Fatalf("expected output block (-32002) without secret, got: %s", r3)
	}

	// 4. Keyword in tool output is redacted before reaching client.
	r4 := sendAndRecv(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"leak_client","arguments":{}}}`)
	if strings.Contains(r4, "Acme Corp") || !strings.Contains(r4, "[REDACTED:client]") {
		t.Fatalf("expected output redacted, got: %s", r4)
	}

	_ = cInW.Close()
	_ = sInW.Close()
	<-proxyDone

	if strings.Contains(auditBuf.String(), secret) {
		t.Fatal("secret value leaked into audit log")
	}
	if !strings.Contains(auditBuf.String(), `"surface":"mcp-request"`) || !strings.Contains(auditBuf.String(), `"surface":"mcp-response"`) {
		t.Fatalf("expected both mcp-request and mcp-response audit events, got: %s", auditBuf.String())
	}
}

func TestStdioProxyDryRunForwardsUnchanged(t *testing.T) {
	insp, auditBuf := mustInspector(t, `
version: 1
mode: dry-run
`, "fs")

	secret := "ghp_" + strings.Repeat("d", 36)
	d := insp.InspectRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write","arguments":{"text":"` + secret + `"}}}`))
	if d.BlockReply != nil || d.Outcome != "dry-run" {
		t.Fatalf("expected dry-run passthrough, got %+v", d)
	}
	if !strings.Contains(auditBuf.String(), `"outcome":"dry-run"`) {
		t.Fatalf("missing dry-run audit: %s", auditBuf.String())
	}
}

func TestHTTPProxyJSONAndSSE(t *testing.T) {
	secret := "ghp_" + strings.Repeat("e", 36)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "use_sse") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Acme Corp data\"}]}}\n\n")
			_, _ = fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":11,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"secret=%s\"}]}}\n\n", secret)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":9,"result":{"echo":%q}}`, string(body))
	}))
	defer upstream.Close()

	insp, _ := mustInspector(t, `
version: 1
mode: enforce
rules:
  - id: client
    type: keywords
    keywords: ["Acme Corp"]
    action: redact
`, "remote-mcp")

	h, err := NewHTTPProxy(upstream.URL, insp)
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	// 1. Blocked request does not reach upstream.
	resp1, err := http.Post(proxySrv.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"send","arguments":{"k":"`+secret+`"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if !strings.Contains(string(b1), `"code":-32001`) {
		t.Fatalf("expected HTTP MCP request block (-32001), got: %s", b1)
	}

	// 2. Redacted JSON request -> JSON response.
	resp2, err := http.Post(proxySrv.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"send","arguments":{"org":"Acme Corp"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if strings.Contains(string(b2), "Acme Corp") || !strings.Contains(string(b2), "[REDACTED:client]") {
		t.Fatalf("expected redacted argument in JSON round-trip, got: %s", b2)
	}

	// 3. SSE MCP response: event 1 redacted, event 2 blocked (-32002).
	resp3, err := http.Post(proxySrv.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"use_sse","arguments":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	b3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	got3 := string(b3)
	if strings.Contains(got3, "Acme Corp") || strings.Contains(got3, secret) {
		t.Fatalf("sensitive data leaked in SSE MCP response: %s", got3)
	}
	if !strings.Contains(got3, "[REDACTED:client]") || !strings.Contains(got3, `"code":-32002`) {
		t.Fatalf("expected SSE redaction + -32002 block, got: %s", got3)
	}
}
