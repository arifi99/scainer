package mcpproxy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAllClientRequestsAreInspected(t *testing.T) {
	for name, format := range map[string]string{
		"prompts/get":         `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p","arguments":{"k":"%"}}}`,
		"completion/complete": `{"jsonrpc":"2.0","id":1,"method":"completion/complete","params":{"argument":{"name":"q","value":"%"}}}`,
		"unknown method":      `{"jsonrpc":"2.0","id":1,"method":"vendor/custom","params":["%"]}`,
		"notification":        `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":4,"reason":"%"}}`,
		"tools/call _meta":    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{},"_meta":{"k":"%"}}}`,
		"resources/read":      `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"db://x?q=%"}}`,
		"not JSON":            `{"jsonrpc":"2.0", % `,
	} {
		t.Run(name, func(t *testing.T) {
			insp, auditBuf := mustInspector(t, leakPolicyEnforce, "fs")
			d := insp.InspectRequest([]byte(strings.Replace(format, "%", leakSecret, 1)))
			if d.Outcome != "blocked" || d.Forward != nil || !strings.Contains(string(d.BlockReply), `"code":-32001`) || strings.Contains(string(d.BlockReply), leakSecret) {
				t.Fatalf("expected -32001 block, got %s: %s%s", d.Outcome, d.Forward, d.BlockReply)
			}
			if !strings.Contains(auditBuf.String(), `"surface":"mcp-request"`) || strings.Contains(auditBuf.String(), leakSecret) {
				t.Fatalf("unexpected audit log: %s", auditBuf)
			}
			if len(insp.pending) != 0 {
				t.Fatalf("blocked request still tracked: %v", insp.pending)
			}

			d = insp.InspectRequest([]byte(strings.Replace(format, "%", "Acme Corp", 1)))
			if d.Outcome != "redacted" || strings.Contains(string(d.Forward), "Acme Corp") || !strings.Contains(string(d.Forward), "[REDACTED:client]") {
				t.Fatalf("expected redaction, got %s: %s", d.Outcome, d.Forward)
			}

			clean := strings.Replace(format, "%", "hello", 1)
			if d := insp.InspectRequest([]byte(clean)); d.Outcome != "clean" || string(d.Forward) != clean {
				t.Fatalf("clean request changed: %+v", d)
			}

			dry, _ := mustInspector(t, leakPolicyDryRun, "fs")
			raw := strings.Replace(format, "%", leakSecret, 1)
			if d := dry.InspectRequest([]byte(raw)); d.Outcome != "dry-run" || string(d.Forward) != raw {
				t.Fatalf("dry-run request changed: %+v", d)
			}
		})
	}
}

// A blocked answer to a server request must reach the server as an error for
// that request. Replying to the client would reuse an id it never sent.
func TestClientResponsesAreInspected(t *testing.T) {
	insp, _ := mustInspector(t, leakPolicyEnforce, "fs")
	for _, raw := range []string{
		`{"jsonrpc":"2.0","id":5,"result":{"content":{"type":"text","text":"` + leakSecret + `"}}}`,
		`{"jsonrpc":"2.0","id":5,"error":{"code":1,"message":"` + leakSecret + `"}}`,
		`[{"jsonrpc":"2.0","id":5,"result":"` + leakSecret + `"}]`,
	} {
		d := insp.InspectRequest([]byte(raw))
		got := string(d.Forward)
		if d.BlockReply != nil || d.Outcome != "blocked" || strings.Contains(got, leakSecret) || !strings.Contains(got, `"code":-32001`) || !strings.Contains(got, `"id":5`) {
			t.Fatalf("expected an error forwarded to the server, got %s: %s / %s", d.Outcome, d.Forward, d.BlockReply)
		}
	}
}

func TestServerNotificationsAreInspected(t *testing.T) {
	insp, auditBuf := mustInspector(t, leakPolicyEnforce, "fs")
	note := func(text string) string {
		return `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"` + text + `"}}`
	}
	if d := insp.InspectResponse([]byte(note(leakSecret))); d.Outcome != "blocked" || len(d.Forward) != 0 {
		t.Fatalf("expected notification dropped, got %s: %s", d.Outcome, d.Forward)
	}
	if !strings.Contains(auditBuf.String(), `"path":"notifications/message"`) || strings.Contains(auditBuf.String(), leakSecret) {
		t.Fatalf("unexpected audit log: %s", auditBuf)
	}
	if d := insp.InspectResponse([]byte(note("for Acme Corp"))); d.Outcome != "redacted" || !strings.Contains(string(d.Forward), "for [REDACTED:client]") {
		t.Fatalf("expected redaction, got %s: %s", d.Outcome, d.Forward)
	}
	d := insp.InspectResponse([]byte("[" + note(leakSecret) + `,{"jsonrpc":"2.0","id":1,"result":{}}]`))
	if string(d.Forward) != `[{"jsonrpc":"2.0","id":1,"result":{}}]` {
		t.Fatalf("expected only the notification removed from the batch, got %s", d.Forward)
	}

	reply := `data: {"jsonrpc":"2.0","id":1,"result":{}}` + "\n\n"
	_, got, _ := proxyRoundTrip(t, leakPolicyEnforce, cannedReply{200, "text/event-stream", "", []byte("id: 7\ndata: " + note(leakSecret) + "\n\n" + reply)})
	if got != "id: 7\n\n"+reply {
		t.Fatalf("expected the event emptied and the stream continued, got %q", got)
	}
	_, got, _ = proxyRoundTrip(t, leakPolicyEnforce, cannedReply{200, "application/json", "", []byte(note(leakSecret))})
	if !json.Valid([]byte(got)) || strings.Contains(got, leakSecret) {
		t.Fatalf("expected a valid JSON body, got %q", got)
	}
}

func TestServerRequestsAreInspected(t *testing.T) {
	insp, _ := mustInspector(t, leakPolicyEnforce, "fs")
	// The server numbers its own requests, so its id 1 is not the client's id 1.
	insp.InspectRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{}}}`))

	sample := func(text string) []byte {
		return []byte(`{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"` + text + `"}}]}}`)
	}
	d := insp.InspectResponse(sample(leakSecret))
	var msg map[string]any
	if err := json.Unmarshal(d.Forward, &msg); err != nil || d.Outcome != "blocked" || strings.Contains(string(d.Forward), leakSecret) {
		t.Fatalf("expected block, got %s: %s", d.Outcome, d.Forward)
	}
	// Still a request, so the client refuses it and the server gets its answer.
	if msg["method"] != blockedRequestMethod || msg["id"] != 1.0 || msg["error"] != nil {
		t.Fatalf("expected a neutral request with the same id, got %s", d.Forward)
	}
	if d := insp.InspectResponse(sample("Acme Corp")); d.Outcome != "redacted" || strings.Contains(string(d.Forward), "Acme Corp") {
		t.Fatalf("expected redaction, got %s: %s", d.Outcome, d.Forward)
	}
	if insp.pending["1"] != "t" {
		t.Fatalf("server request disturbed client request tracking: %v", insp.pending)
	}
}

func TestHTTPProxyLeavesEmptyCompressedBodyEmpty(t *testing.T) {
	resp, got, _ := proxyRoundTrip(t, leakPolicyEnforce, cannedReply{200, "application/json", "gzip", compress(t, "gzip", "")})
	if resp.StatusCode != 200 || got != "" {
		t.Fatalf("expected an empty body, got %d %q", resp.StatusCode, got)
	}
}
