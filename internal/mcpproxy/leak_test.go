package mcpproxy

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	leakPolicyEnforce = `
version: 1
mode: enforce
rules:
  - id: client
    type: keywords
    keywords: ["Acme Corp"]
    action: redact
`
	leakPolicyDryRun = `
version: 1
mode: dry-run
`
)

var leakSecret = "ghp_" + strings.Repeat("z", 36)

func compress(t *testing.T, enc, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	var zw io.WriteCloser
	switch enc {
	case "gzip":
		zw = gzip.NewWriter(&buf)
	case "deflate":
		zw = zlib.NewWriter(&buf)
	default:
		return []byte(body)
	}
	if _, err := io.WriteString(zw, body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type cannedReply struct {
	status      int
	contentType string
	encoding    string
	body        []byte
}

// proxyRoundTrip sends one tools/call through an HTTP proxy whose upstream
// always answers with reply, and returns what the MCP client receives.
func proxyRoundTrip(t *testing.T, policyYAML string, reply cannedReply) (*http.Response, string, string) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", reply.contentType)
		if reply.encoding != "" {
			w.Header().Set("Content-Encoding", reply.encoding)
		}
		w.WriteHeader(reply.status)
		_, _ = w.Write(reply.body)
	}))
	defer upstream.Close()

	insp, auditBuf := mustInspector(t, policyYAML, "remote-mcp")
	h, err := NewHTTPProxy(upstream.URL, insp)
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	resp, err := http.Post(proxySrv.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get","arguments":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b), auditBuf.String()
}

func TestHTTPProxyBlocksCompressedResponses(t *testing.T) {
	msg := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"token=` + leakSecret + `"}]}}`
	for _, enc := range []string{"gzip", "deflate"} {
		for _, tc := range []struct{ name, contentType, body string }{
			{"json", "application/json", msg},
			{"sse", "text/event-stream", "data: " + msg + "\n\n"},
		} {
			t.Run(enc+"/"+tc.name, func(t *testing.T) {
				resp, got, auditLog := proxyRoundTrip(t, leakPolicyEnforce, cannedReply{200, tc.contentType, enc, compress(t, enc, tc.body)})
				// The test client only undoes gzip, so compare compressed bytes too.
				if strings.Contains(got, leakSecret) || !strings.Contains(got, `"code":-32002`) {
					t.Fatalf("expected -32002 block, got: %q", got)
				}
				if ce := resp.Header.Get("Content-Encoding"); ce != "" {
					t.Fatalf("expected Content-Encoding stripped, got %q", ce)
				}
				if !strings.Contains(auditLog, `"outcome":"blocked"`) || strings.Contains(auditLog, leakSecret) {
					t.Fatalf("unexpected audit log: %s", auditLog)
				}
			})
		}
	}
}

func TestHTTPProxyUnscannableResponseFailsClosed(t *testing.T) {
	msg := `{"jsonrpc":"2.0","id":1,"result":{"text":"` + leakSecret + `"}}`
	cases := map[string]cannedReply{
		"unsupported encoding json": {200, "application/json", "br", []byte(msg)},
		"unsupported encoding sse":  {200, "text/event-stream", "br", []byte("data: " + msg + "\n\n")},
		"corrupt deflate":           {200, "application/json", "deflate", []byte(msg)},
		"oversized":                 {200, "application/json", "", []byte(strings.Repeat(" ", maxHTTPBodyBytes) + msg)},
		"decompression bomb":        {200, "application/json", "deflate", compress(t, "deflate", strings.Repeat(" ", maxHTTPBodyBytes)+msg)},
	}
	for name, reply := range cases {
		t.Run(name, func(t *testing.T) {
			resp, got, auditLog := proxyRoundTrip(t, leakPolicyEnforce, reply)
			if resp.StatusCode != http.StatusBadGateway || strings.Contains(got, leakSecret) || !strings.Contains(got, `"code":-32002`) {
				t.Fatalf("expected 502 with -32002, got %d: %.300q", resp.StatusCode, got)
			}
			if !strings.Contains(auditLog, `"mcp-unscannable"`) {
				t.Fatalf("missing mcp-unscannable audit event: %s", auditLog)
			}

			resp, got, _ = proxyRoundTrip(t, leakPolicyDryRun, reply)
			if resp.StatusCode != http.StatusOK || got != string(reply.body) {
				t.Fatalf("dry-run must forward the original body, got %d with %d bytes, want %d", resp.StatusCode, len(got), len(reply.body))
			}
		})
	}
}

// A compressed event stream must still be delivered event by event.
func TestHTTPProxyStreamsGzipSSE(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"text\":\"first\"}}\n\n")
		_ = zw.Flush()
		w.(http.Flusher).Flush()
		<-release
		_ = zw.Close()
	}))
	defer upstream.Close()

	insp, _ := mustInspector(t, leakPolicyEnforce, "remote-mcp")
	h, err := NewHTTPProxy(upstream.URL, insp)
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	defer close(release) // before the servers close, which wait for the handler

	got := make(chan string, 1)
	go func() {
		resp, err := http.Get(proxySrv.URL)
		if err != nil {
			got <- err.Error()
			return
		}
		defer func() { _ = resp.Body.Close() }()
		buf := make([]byte, 512)
		n, _ := resp.Body.Read(buf)
		got <- string(buf[:n])
	}()
	select {
	case s := <-got:
		if !strings.Contains(s, "first") {
			t.Fatalf("unexpected first event: %q", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first event was held back until the stream ended")
	}
}

func TestHTTPProxyScansCompressedRequests(t *testing.T) {
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Header.Get("Content-Encoding")+"|"+string(b))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer upstream.Close()
	insp, _ := mustInspector(t, leakPolicyEnforce, "remote-mcp")
	h, err := NewHTTPProxy(upstream.URL, insp)
	if err != nil {
		t.Fatal(err)
	}

	send := func(enc string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		req.Header.Set("Content-Encoding", enc)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	call := func(arg string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send","arguments":{"k":"` + arg + `"}}}`
	}

	if rec := send("gzip", compress(t, "gzip", call(leakSecret))); !strings.Contains(rec.Body.String(), `"code":-32001`) {
		t.Fatalf("expected -32001, got: %s", rec.Body)
	}
	if rec := send("br", []byte(call(leakSecret))); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for an unsupported encoding, got %d", rec.Code)
	}
	if len(seen) != 0 {
		t.Fatalf("blocked request reached upstream: %q", seen)
	}
	send("gzip", compress(t, "gzip", call("hello")))
	if len(seen) != 1 || seen[0] != "|"+call("hello") {
		t.Fatalf("expected the decoded request without Content-Encoding, got %q", seen)
	}
}

func TestBatchResponseIsInspectedPerMessage(t *testing.T) {
	batch := `[{"jsonrpc":"2.0","id":1,"result":{"text":"fine"}},` +
		`{"jsonrpc":"2.0","id":2,"result":{"text":"` + leakSecret + `"}},` +
		`{"jsonrpc":"2.0","id":3,"result":{"text":"for Acme Corp"}},` +
		`{"jsonrpc":"2.0","id":4,"error":{"code":-1,"message":"` + leakSecret + `"}}]`

	check := func(t *testing.T, got string) {
		t.Helper()
		if strings.Contains(got, leakSecret) || strings.Contains(got, "Acme Corp") {
			t.Fatalf("sensitive data leaked: %s", got)
		}
		var msgs []struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(got), &msgs); err != nil || len(msgs) != 4 {
			t.Fatalf("expected a 4-message batch, got err=%v: %s", err, got)
		}
		if string(msgs[0].Result) != `{"text":"fine"}` {
			t.Fatalf("clean message changed: %s", got)
		}
		if !strings.Contains(string(msgs[2].Result), "[REDACTED:client]") {
			t.Fatalf("expected message 3 redacted: %s", got)
		}
		for _, i := range []int{1, 3} {
			if msgs[i].ID != i+1 || msgs[i].Error == nil || msgs[i].Error.Code != errCodeResponseBlocked {
				t.Fatalf("expected message %d blocked: %s", i+1, got)
			}
		}
	}

	t.Run("json", func(t *testing.T) {
		_, got, _ := proxyRoundTrip(t, leakPolicyEnforce, cannedReply{200, "application/json", "", []byte(batch)})
		check(t, got)
	})
	t.Run("sse", func(t *testing.T) {
		_, got, _ := proxyRoundTrip(t, leakPolicyEnforce, cannedReply{200, "text/event-stream", "", []byte("data: " + batch + "\n\n")})
		check(t, strings.TrimSpace(strings.TrimPrefix(got, "data: ")))
	})
	t.Run("dry-run", func(t *testing.T) {
		insp, _ := mustInspector(t, leakPolicyDryRun, "fs")
		if d := insp.InspectResponse([]byte(batch)); string(d.Forward) != batch || d.Outcome != "dry-run" {
			t.Fatalf("expected unchanged dry-run batch, got %+v", d)
		}
	})
}

func TestBatchRequestIsInspected(t *testing.T) {
	call := func(id, arg string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"send","arguments":{"k":"` + arg + `"}}}`
	}
	insp, _ := mustInspector(t, leakPolicyEnforce+"mcp:\n  blocked_tools: [\"delete_*\"]\n", "fs")

	blocked := map[string]string{
		"secret":       "[" + call("1", "ok") + "," + call("2", leakSecret) + "]",
		"blocked tool": `[` + call("1", "ok") + `,{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_user"}}]`,
	}
	for name, batch := range blocked {
		d := insp.InspectRequest([]byte(batch))
		if d.Outcome != "blocked" || d.Forward != nil {
			t.Fatalf("%s: expected the batch held back, got %+v", name, d)
		}
		var replies []struct {
			ID    int `json:"id"`
			Error struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(d.BlockReply, &replies); err != nil || len(replies) != 2 {
			t.Fatalf("%s: expected one reply per request, got err=%v: %s", name, err, d.BlockReply)
		}
		for i, r := range replies {
			if r.ID != i+1 || r.Error.Code != errCodeRequestBlocked {
				t.Fatalf("%s: unexpected reply %d: %s", name, i, d.BlockReply)
			}
		}
		if strings.Contains(string(d.BlockReply), leakSecret) {
			t.Fatalf("%s: secret echoed in reply", name)
		}
		if len(insp.pending) != 0 {
			t.Fatalf("%s: unsent requests still tracked: %v", name, insp.pending)
		}
	}

	d := insp.InspectRequest([]byte("[" + call("1", "ok") + "," + call("2", "Acme Corp") + "]"))
	if d.Outcome != "redacted" || strings.Contains(string(d.Forward), "Acme Corp") || !json.Valid(d.Forward) {
		t.Fatalf("expected redacted batch, got %s: %s", d.Outcome, d.Forward)
	}
	clean := "[ " + call("1", "ok") + " ]"
	if d := insp.InspectRequest([]byte(clean)); d.Outcome != "clean" || string(d.Forward) != clean {
		t.Fatalf("expected clean batch unchanged, got %+v", d)
	}
}

func TestErrorRepliesAreInspected(t *testing.T) {
	insp, auditBuf := mustInspector(t, leakPolicyEnforce, "fs")
	for name, raw := range map[string]string{
		"message":           `{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"bad token ` + leakSecret + `"}}`,
		"data":              `{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"failed","data":{"env":["` + leakSecret + `"]}}}`,
		"result plus error": `{"jsonrpc":"2.0","id":7,"result":{},"error":{"code":1,"message":"` + leakSecret + `"}}`,
	} {
		d := insp.InspectResponse([]byte(raw))
		if d.Outcome != "blocked" || strings.Contains(string(d.Forward), leakSecret) || !strings.Contains(string(d.Forward), `"id":7`) {
			t.Fatalf("%s: expected block, got %s: %s", name, d.Outcome, d.Forward)
		}
	}
	d := insp.InspectResponse([]byte(`{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"no Acme Corp row"}}`))
	if d.Outcome != "redacted" || !strings.Contains(string(d.Forward), `"code":-32000`) || !strings.Contains(string(d.Forward), "[REDACTED:client]") {
		t.Fatalf("expected redacted error, got %s: %s", d.Outcome, d.Forward)
	}
	if strings.Contains(auditBuf.String(), leakSecret) {
		t.Fatal("secret value leaked into audit log")
	}
}

func TestHTTPProxyInspectsErrorStatusBodies(t *testing.T) {
	for name, reply := range map[string]cannedReply{
		"json-rpc error": {500, "application/json", "", []byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"` + leakSecret + `"}}`)},
		"other json":     {400, "application/json", "", []byte(`{"detail":"` + leakSecret + `"}`)},
		"secret in id":   {400, "application/json", "", []byte(`{"id":"` + leakSecret + `"}`)},
		"plain text":     {502, "text/plain", "", []byte("panic: token " + leakSecret)},
		"gzip text":      {500, "text/plain", "gzip", compress(t, "gzip", "panic: token "+leakSecret)},
	} {
		t.Run(name, func(t *testing.T) {
			resp, got, _ := proxyRoundTrip(t, leakPolicyEnforce, reply)
			if resp.StatusCode != reply.status || strings.Contains(got, leakSecret) || !strings.Contains(got, `"code":-32002`) {
				t.Fatalf("expected status %d with -32002, got %d: %s", reply.status, resp.StatusCode, got)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
				t.Fatalf("expected JSON block reply, got %q", ct)
			}
		})
	}

	body := `{"error":"invalid_token"}`
	resp, got, _ := proxyRoundTrip(t, leakPolicyEnforce, cannedReply{401, "application/json", "", []byte(body)})
	if resp.StatusCode != 401 || got != body {
		t.Fatalf("clean error reply changed: %d %s", resp.StatusCode, got)
	}
}

func TestNestedBatchesDoNotBypassInspection(t *testing.T) {
	insp, _ := mustInspector(t, leakPolicyEnforce, "fs")
	req := `[[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send","arguments":{"k":"` + leakSecret + `"}}}]]`
	if d := insp.InspectRequest([]byte(req)); d.BlockReply == nil || strings.Contains(string(d.BlockReply), leakSecret) {
		t.Fatalf("expected nested request batch blocked, got %+v", d)
	}
	resp := `[[{"jsonrpc":"2.0","id":1,"result":"` + leakSecret + `"}]]`
	if d := insp.InspectResponse([]byte(resp)); d.Outcome != "blocked" || strings.Contains(string(d.Forward), leakSecret) {
		t.Fatalf("expected nested response batch blocked, got %+v", d)
	}
}
