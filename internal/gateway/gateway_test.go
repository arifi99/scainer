package gateway

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/policy"
)

type harness struct {
	gw         *httptest.Server
	hits       atomic.Int32
	lastBody   atomic.Value // string
	lastHeader atomic.Value // http.Header
	audit      *strings.Builder
}

func newHarness(t *testing.T, mode string) *harness {
	t.Helper()
	h := &harness{audit: &strings.Builder{}}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.hits.Add(1)
		h.lastBody.Store(string(b))
		h.lastHeader.Store(r.Header.Clone())
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(upstream.Close)

	p, err := policy.Parse([]byte(`
version: 1
mode: ` + mode + `
rules:
  - id: client
    type: keywords
    keywords: ["Acme Corp"]
    action: redact
gateway:
  routes:
    - {prefix: /v1/messages, upstream: "` + upstream.URL + `"}
    - {prefix: /v1/chat/completions, upstream: "` + upstream.URL + `"}
    - {prefix: /v1/responses, upstream: "` + upstream.URL + `"}
`))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(p)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(p, eng, audit.NewWriter(h.audit))
	if err != nil {
		t.Fatal(err)
	}
	h.gw = httptest.NewServer(g)
	t.Cleanup(h.gw.Close)
	return h
}

func (h *harness) post(t *testing.T, path, body string) (int, string) {
	t.Helper()
	resp, err := http.Post(h.gw.URL+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestCleanForwarded(t *testing.T) {
	h := newHarness(t, "enforce")
	code, body := h.post(t, "/v1/messages", `{"prompt":"hello"}`)
	if code != 200 || body != "upstream-ok" || h.hits.Load() != 1 {
		t.Fatalf("code=%d body=%q hits=%d", code, body, h.hits.Load())
	}
}

func TestSecretBlockedNotForwarded(t *testing.T) {
	h := newHarness(t, "enforce")
	secret := "ghp_" + strings.Repeat("b", 36)
	code, body := h.post(t, "/v1/messages", `{"prompt":"key `+secret+`"}`)
	if code != http.StatusForbidden {
		t.Fatalf("want 403, got %d", code)
	}
	if h.hits.Load() != 0 {
		t.Fatal("blocked request reached upstream")
	}
	if strings.Contains(body, secret) || strings.Contains(h.audit.String(), secret) {
		t.Fatal("secret value leaked into response or audit log")
	}
	if !strings.Contains(h.audit.String(), `"outcome":"blocked"`) {
		t.Fatalf("missing audit event: %q", h.audit.String())
	}
}

func TestRedactedBeforeForward(t *testing.T) {
	h := newHarness(t, "enforce")
	code, _ := h.post(t, "/v1/messages", `{"prompt":"deal for Acme Corp"}`)
	if code != 200 {
		t.Fatalf("code=%d", code)
	}
	got, _ := h.lastBody.Load().(string)
	if strings.Contains(got, "Acme") || !strings.Contains(got, "[REDACTED:client]") {
		t.Fatalf("upstream saw %q", got)
	}
}

func TestDryRunForwardsUnchangedButAudits(t *testing.T) {
	h := newHarness(t, "dry-run")
	code, _ := h.post(t, "/v1/messages", `{"prompt":"deal for Acme Corp"}`)
	if code != 200 {
		t.Fatalf("code=%d", code)
	}
	got, _ := h.lastBody.Load().(string)
	if !strings.Contains(got, "Acme Corp") {
		t.Fatalf("dry-run must not rewrite, upstream saw %q", got)
	}
	if !strings.Contains(h.audit.String(), `"outcome":"dry-run"`) {
		t.Fatalf("missing dry-run audit: %q", h.audit.String())
	}
}

func TestCompressedBodyRejected(t *testing.T) {
	h := newHarness(t, "enforce")
	req, _ := http.NewRequest("POST", h.gw.URL+"/v1/messages", strings.NewReader("x"))
	req.Header.Set("Content-Encoding", "br")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType || h.hits.Load() != 0 {
		t.Fatalf("status=%d hits=%d", resp.StatusCode, h.hits.Load())
	}
}

func TestUnknownRoute404(t *testing.T) {
	h := newHarness(t, "enforce")
	if code, _ := h.post(t, "/other", "{}"); code != http.StatusNotFound {
		t.Fatalf("want 404, got %d", code)
	}
}

func TestAnthropicStructuredAndEscapedSecretBlocked(t *testing.T) {
	h := newHarness(t, "enforce")
	escapedSecret := `\u0067hp_` + strings.Repeat("b", 36)
	payload := `{"model":"claude-sonnet-4-20250514","messages":[{"role":"user","content":[{"type":"text","text":"token: ` + escapedSecret + `"}]}]}`
	code, body := h.post(t, "/v1/messages", payload)
	if code != http.StatusForbidden {
		t.Fatalf("want 403, got %d (%s)", code, body)
	}
	if h.hits.Load() != 0 {
		t.Fatal("blocked request reached upstream")
	}
	var errResp map[string]any
	if err := json.Unmarshal([]byte(body), &errResp); err != nil {
		t.Fatalf("invalid error JSON: %v", err)
	}
	if errResp["type"] != "error" {
		t.Fatalf("expected Anthropic error envelope, got %v", errResp)
	}
}

func TestAnthropicRedactionPreservesUnknownFieldsAndValidJSON(t *testing.T) {
	h := newHarness(t, "enforce")
	payload := `{
		"model": "claude-sonnet-4-20250514",
		"thinking": {"type": "enabled", "budget_tokens": 1024},
		"system": [{"type": "text", "text": "Help Acme Corp", "cache_control": {"type": "ephemeral"}}],
		"messages": [
			{"role": "user", "content": [
				{"type": "tool_use", "id": "tu_1", "name": "lookup", "input": {"query": "Acme Corp"}},
				{"type": "tool_result", "tool_use_id": "tu_1", "content": "Result for \"Acme Corp\""}
			]}
		]
	}`
	code, _ := h.post(t, "/v1/messages", payload)
	if code != http.StatusOK {
		t.Fatalf("want 200, got %d", code)
	}
	got, _ := h.lastBody.Load().(string)
	if strings.Contains(got, "Acme Corp") {
		t.Fatalf("secret keyword leaked to upstream: %s", got)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatalf("redacted body is not valid JSON: %v\nbody: %s", err, got)
	}
	if _, ok := parsed["thinking"]; !ok {
		t.Fatalf("unknown field 'thinking' was dropped: %s", got)
	}
	if !strings.Contains(got, "[REDACTED:client]") {
		t.Fatalf("expected redaction marker in upstream body: %s", got)
	}
}

func TestOpenAIChatToolArgumentsNestedJSON(t *testing.T) {
	h := newHarness(t, "enforce")

	// 1. Escaped secret inside nested JSON tool_calls[].function.arguments must be blocked with OpenAI error format.
	escapedSecret := `\u0067hp_` + strings.Repeat("c", 36)
	blockedPayload := `{"model":"gpt-4o","messages":[{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"run","arguments":"{\"token\":\"` + escapedSecret + `\"}"}}]}]}`
	code, body := h.post(t, "/v1/chat/completions", blockedPayload)
	if code != http.StatusForbidden {
		t.Fatalf("want 403, got %d (%s)", code, body)
	}
	var errResp map[string]any
	if err := json.Unmarshal([]byte(body), &errResp); err != nil {
		t.Fatalf("invalid error JSON: %v", err)
	}
	if _, hasType := errResp["type"]; hasType {
		t.Fatalf("OpenAI error should not have top-level 'type', got %v", errResp)
	}
	errObj, ok := errResp["error"].(map[string]any)
	if !ok || errObj["code"] != "policy_violation" {
		t.Fatalf("expected OpenAI error envelope with code=policy_violation, got %v", errResp)
	}

	// 2. Redaction inside nested JSON arguments must keep both outer and inner JSON valid.
	redactPayload := `{"model":"gpt-4o","messages":[{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"search","arguments":"{\"customer\":\"Acme Corp\",\"limit\":10}"}}]}]}`
	code, _ = h.post(t, "/v1/chat/completions", redactPayload)
	if code != http.StatusOK {
		t.Fatalf("want 200, got %d", code)
	}
	got, _ := h.lastBody.Load().(string)
	var outer map[string]any
	if err := json.Unmarshal([]byte(got), &outer); err != nil {
		t.Fatalf("outer JSON invalid: %v", err)
	}
	msgs := outer["messages"].([]any)
	tc := msgs[0].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
	argsStr := tc["function"].(map[string]any)["arguments"].(string)
	var inner map[string]any
	if err := json.Unmarshal([]byte(argsStr), &inner); err != nil {
		t.Fatalf("inner arguments JSON invalid after redaction: %v (%s)", err, argsStr)
	}
	if inner["customer"] != "[REDACTED:client]" {
		t.Fatalf("expected redacted customer, got %v", inner["customer"])
	}
}

func TestOpenAIResponsesStructuredScanAndRedact(t *testing.T) {
	h := newHarness(t, "enforce")
	payload := `{
		"model": "gpt-4.1",
		"instructions": "Work on Acme Corp project",
		"input": [
			{"type": "function_call", "call_id": "c1", "name": "fetch", "arguments": "{\"org\":\"Acme Corp\"}"},
			{"type": "function_call_output", "call_id": "c1", "output": "Acme Corp data"}
		]
	}`
	code, _ := h.post(t, "/v1/responses", payload)
	if code != http.StatusOK {
		t.Fatalf("want 200, got %d", code)
	}
	got, _ := h.lastBody.Load().(string)
	if strings.Contains(got, "Acme Corp") {
		t.Fatalf("keyword leaked in /v1/responses: %s", got)
	}
	if !strings.Contains(got, "[REDACTED:client]") {
		t.Fatalf("expected redaction marker in /v1/responses: %s", got)
	}
}

func TestCompressedBodiesDecodedAndScanned(t *testing.T) {
	h := newHarness(t, "enforce")
	payload := `{"model":"claude-sonnet-4-20250514","messages":[{"role":"user","content":"Project for Acme Corp"}]}`

	for _, enc := range []string{"gzip", "deflate", "zstd"} {
		t.Run(enc, func(t *testing.T) {
			var buf bytes.Buffer
			var zw io.WriteCloser
			switch enc {
			case "gzip":
				zw = gzip.NewWriter(&buf)
			case "deflate":
				zw = zlib.NewWriter(&buf)
			case "zstd":
				zw, _ = zstd.NewWriter(&buf)
			}
			_, _ = zw.Write([]byte(payload))
			_ = zw.Close()

			req, _ := http.NewRequest("POST", h.gw.URL+"/v1/messages", &buf)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Encoding", enc)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: want 200, got %d", enc, resp.StatusCode)
			}
			got, _ := h.lastBody.Load().(string)
			if strings.Contains(got, "Acme Corp") || !strings.Contains(got, "[REDACTED:client]") {
				t.Fatalf("%s: expected redacted upstream body, got %s", enc, got)
			}
			hdr, _ := h.lastHeader.Load().(http.Header)
			if hdr.Get("Content-Encoding") != "" {
				t.Fatalf("%s: expected Content-Encoding stripped, got %q", enc, hdr.Get("Content-Encoding"))
			}
		})
	}
}

func TestZipBombRejected(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(bytes.Repeat([]byte("A"), 2048))
	_ = zw.Close()

	req, _ := http.NewRequest("POST", "http://localhost/v1/messages", &buf)
	req.Header.Set("Content-Encoding", "gzip")
	_, err := decodeBody(req, 512)
	if !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("want errBodyTooLarge, got %v", err)
	}
}

func TestZstdBombAndGarbageRejected(t *testing.T) {
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	bomb := enc.EncodeAll(bytes.Repeat([]byte("A"), 8<<20), nil)
	for name, body := range map[string][]byte{"bomb": bomb, "garbage": []byte("not zstd"), "truncated": bomb[:len(bomb)/2]} {
		req, _ := http.NewRequest("POST", "http://localhost/v1/responses", bytes.NewReader(body))
		req.Header.Set("Content-Encoding", "zstd")
		if got, err := decodeBody(req, 1<<20); err == nil {
			t.Errorf("%s: want an error, got %d bytes", name, len(got))
		}
	}
}

func TestAcceptEncodingNotForwarded(t *testing.T) {
	h := newHarness(t, "enforce")
	req, _ := http.NewRequest("POST", h.gw.URL+"/v1/messages", strings.NewReader("{}"))
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	hdr, _ := h.lastHeader.Load().(http.Header)
	if got := hdr.Get("Accept-Encoding"); strings.Contains(got, "br") || strings.Contains(got, "zstd") {
		t.Fatalf("upstream was offered encodings that cannot be scanned: %q", got)
	}
}

func TestMalformedJSONRejected(t *testing.T) {
	h := newHarness(t, "enforce")
	code, _ := h.post(t, "/v1/messages", `{"messages": [unclosed`)
	if code != http.StatusBadRequest || h.hits.Load() != 0 {
		t.Fatalf("want 400 and 0 upstream hits, got %d and %d", code, h.hits.Load())
	}
}

func TestBase64ImagesSkipped(t *testing.T) {
	h := newHarness(t, "enforce")
	// Even if a base64 blob happened to contain a keyword, image data should be skipped.
	payload := `{
		"messages": [
			{"role": "user", "content": [
				{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "Acme Corp base64blob"}},
				{"type": "image_url", "image_url": {"url": "data:image/png;base64,Acme Corp"}}
			]}
		]
	}`
	code, _ := h.post(t, "/v1/messages", payload)
	if code != http.StatusOK {
		t.Fatalf("want 200, got %d", code)
	}
	got, _ := h.lastBody.Load().(string)
	if strings.Contains(got, "[REDACTED:client]") {
		t.Fatalf("base64 image payload should not be redacted: %s", got)
	}
}
