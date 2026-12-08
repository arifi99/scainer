package gateway

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/policy"
)

func newResponseHarness(t *testing.T, mode string, handler http.HandlerFunc) (*httptest.Server, *strings.Builder, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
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
	auditBuf := &strings.Builder{}
	g, err := New(p, eng, audit.NewWriter(auditBuf))
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(g)
	t.Cleanup(gw.Close)
	return gw, auditBuf, &hits
}

func TestNonStreamingJSONResponseBlocked(t *testing.T) {
	secret := "ghp_" + strings.Repeat("d", 36)
	gw, auditBuf, _ := newResponseHarness(t, "enforce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"msg_1","content":[{"type":"text","text":"here is %s"}]}`, secret)
	})

	resp, err := http.Post(gw.URL+"/v1/messages", "application/json", strings.NewReader(`{"messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403, got %d (%s)", resp.StatusCode, body)
	}
	if strings.Contains(string(body), secret) || strings.Contains(auditBuf.String(), secret) {
		t.Fatal("secret leaked into response or audit log")
	}
	if !strings.Contains(auditBuf.String(), `"surface":"gateway-response"`) || !strings.Contains(auditBuf.String(), `"outcome":"blocked"`) {
		t.Fatalf("unexpected audit log: %s", auditBuf.String())
	}
}

func TestNonStreamingJSONResponseRedacted(t *testing.T) {
	gw, auditBuf, _ := newResponseHarness(t, "enforce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = zw.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"Welcome to Acme Corp"}}]}`))
		_ = zw.Close()
	})

	resp, err := http.Post(gw.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("want 200, got %d", resp.StatusCode)
	}
	if strings.Contains(string(body), "Acme Corp") || !strings.Contains(string(body), "[REDACTED:client]") {
		t.Fatalf("expected redacted response, got %s", body)
	}
	if !strings.Contains(auditBuf.String(), `"outcome":"redacted"`) {
		t.Fatalf("missing redacted audit: %s", auditBuf.String())
	}
}

func TestSSEResponseSplitSecretBlocked(t *testing.T) {
	p1 := "ghp_" + strings.Repeat("a", 12)
	p2 := strings.Repeat("b", 12)
	p3 := strings.Repeat("c", 12)
	fullSecret := p1 + p2 + p3

	cases := []struct {
		name   string
		path   string
		events []string
		errSub string
	}{
		{
			name: "anthropic",
			path: "/v1/messages",
			events: []string{
				"event: content_block_delta\ndata: " + fmt.Sprintf(`{"type":"content_block_delta","delta":{"type":"text_delta","text":%q}}`, "key: "+p1) + "\n\n",
				"event: content_block_delta\ndata: " + fmt.Sprintf(`{"type":"content_block_delta","delta":{"type":"text_delta","text":%q}}`, p2) + "\n\n",
				"event: content_block_delta\ndata: " + fmt.Sprintf(`{"type":"content_block_delta","delta":{"type":"text_delta","text":%q}}`, p3) + "\n\n",
				"event: content_block_delta\ndata: " + `{"type":"content_block_delta","delta":{"type":"text_delta","text":"SHOULD_NOT_APPEAR"}}` + "\n\n",
			},
			errSub: "event: error",
		},
		{
			name: "openai-chat",
			path: "/v1/chat/completions",
			events: []string{
				"data: " + fmt.Sprintf(`{"choices":[{"delta":{"content":%q}}]}`, "key: "+p1) + "\n\n",
				"data: " + fmt.Sprintf(`{"choices":[{"delta":{"content":%q}}]}`, p2) + "\n\n",
				"data: " + fmt.Sprintf(`{"choices":[{"delta":{"content":%q}}]}`, p3) + "\n\n",
				"data: " + `{"choices":[{"delta":{"content":"SHOULD_NOT_APPEAR"}}]}` + "\n\n",
			},
			errSub: `"code":"policy_violation"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw, auditBuf, _ := newResponseHarness(t, "enforce", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				fl, _ := w.(http.Flusher)
				for _, ev := range tc.events {
					_, _ = io.WriteString(w, ev)
					if fl != nil {
						fl.Flush()
					}
				}
			})

			resp, err := http.Post(gw.URL+tc.path, "application/json", strings.NewReader(`{"stream":true}`))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			out, _ := io.ReadAll(resp.Body)
			got := string(out)

			if strings.Contains(got, "SHOULD_NOT_APPEAR") {
				t.Fatalf("stream continued after blocked secret: %s", got)
			}
			if strings.Contains(got, p3) || strings.Contains(got, fullSecret) {
				t.Fatalf("final secret chunk leaked to client: %s", got)
			}
			if !strings.Contains(got, tc.errSub) {
				t.Fatalf("expected SSE error event (%q), got: %s", tc.errSub, got)
			}
			if strings.Contains(auditBuf.String(), fullSecret) {
				t.Fatal("secret leaked into audit log")
			}
			if !strings.Contains(auditBuf.String(), `"surface":"gateway-response"`) || !strings.Contains(auditBuf.String(), `"outcome":"blocked"`) {
				t.Fatalf("expected gateway-response blocked audit, got: %s", auditBuf.String())
			}
		})
	}
}

func TestSSEResponseSplitKeywordRedacted(t *testing.T) {
	gw, auditBuf, _ := newResponseHarness(t, "enforce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Project Acme \"}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Corp is secret\"}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})

	resp, err := http.Post(gw.URL+"/v1/responses", "application/json", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	got := string(out)

	if strings.Contains(got, "Corp is secret") {
		t.Fatalf("expected Corp to be redacted in chunk 2, got: %s", got)
	}
	if !strings.Contains(got, "[REDACTED:client] is secret") {
		t.Fatalf("expected redacted suffix preserved, got: %s", got)
	}
	if !strings.Contains(auditBuf.String(), `"outcome":"redacted"`) {
		t.Fatalf("expected redacted audit event, got: %s", auditBuf.String())
	}
}

func TestSSEResponseDryRunAuditsWithoutModifying(t *testing.T) {
	secret := "ghp_" + strings.Repeat("e", 36)
	gw, auditBuf, _ := newResponseHarness(t, "dry-run", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", secret[:20])
		_, _ = fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", secret[20:])
	})

	resp, err := http.Post(gw.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)

	if !strings.Contains(string(out), secret[20:]) {
		t.Fatalf("dry-run must pass stream through unchanged, got: %s", out)
	}
	if !strings.Contains(auditBuf.String(), `"outcome":"dry-run"`) {
		t.Fatalf("expected dry-run audit event, got: %s", auditBuf.String())
	}
}

func TestWebSocketUpgradeRejectedFailClosed(t *testing.T) {
	gw, auditBuf, hits := newResponseHarness(t, "enforce", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req, _ := http.NewRequest("GET", gw.URL+"/v1/responses", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("want 501, got %d (%s)", resp.StatusCode, body)
	}
	if hits.Load() != 0 {
		t.Fatal("websocket request must not reach upstream")
	}
	var errResp map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(body), &errResp); err != nil {
		t.Fatalf("invalid error JSON: %v", err)
	}
	if !strings.Contains(auditBuf.String(), `"websocket-disabled"`) {
		t.Fatalf("expected websocket-disabled audit event, got: %s", auditBuf.String())
	}
}

func newPlaceholderHarness(t *testing.T, restore bool, handler http.HandlerFunc) (*httptest.Server, *strings.Builder) {
	t.Helper()
	upstream := httptest.NewServer(handler)
	t.Cleanup(upstream.Close)

	restoreStr := "false"
	if restore {
		restoreStr = "true"
	}
	p, err := policy.Parse([]byte(`
version: 1
mode: enforce
redaction:
  mode: placeholder
  restore_in_response: ` + restoreStr + `
rules:
  - id: client
    type: keywords
    keywords: ["Acme Corp", "Beta LLC"]
    action: redact
gateway:
  routes:
    - {prefix: /v1/messages, upstream: "` + upstream.URL + `"}
    - {prefix: /v1/chat/completions, upstream: "` + upstream.URL + `"}
`))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(p)
	if err != nil {
		t.Fatal(err)
	}
	auditBuf := &strings.Builder{}
	g, err := New(p, eng, audit.NewWriter(auditBuf))
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(g)
	t.Cleanup(gw.Close)
	return gw, auditBuf
}

func TestPlaceholderRedactionConsistentAcrossRequestAndRestoredInJSONResponse(t *testing.T) {
	var upstreamSaw string
	gw, _ := newPlaceholderHarness(t, true, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamSaw = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_1","content":[{"type":"text","text":"Contract for SCAINER_REDACT_CLIENT_001 and SCAINER_REDACT_CLIENT_002"}]}`)
	})

	reqBody := `{"system":"Acme Corp","messages":[{"role":"user","content":"Compare Acme Corp with Beta LLC"}]}`
	resp, err := http.Post(gw.URL+"/v1/messages", "application/json", strings.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	gotResp, _ := io.ReadAll(resp.Body)

	if strings.Contains(upstreamSaw, "Acme Corp") || strings.Contains(upstreamSaw, "Beta LLC") {
		t.Fatalf("upstream saw raw sensitive values: %s", upstreamSaw)
	}
	if strings.Count(upstreamSaw, "SCAINER_REDACT_CLIENT_001") != 2 {
		t.Fatalf("expected deterministic reuse of _001 twice, upstream saw: %s", upstreamSaw)
	}
	if !strings.Contains(string(gotResp), "Contract for Acme Corp and Beta LLC") {
		t.Fatalf("expected placeholders restored in response, got: %s", gotResp)
	}
}

func TestPlaceholderRestoredAcrossSplitSSEChunks(t *testing.T) {
	gw, _ := newPlaceholderHarness(t, true, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Hello SCAINER_RED\"}}]}\n\n")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ACT_CLIENT_001!\"}}]}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})

	resp, err := http.Post(gw.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"messages":[{"role":"user","content":"Acme Corp"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	got := string(out)

	if strings.Contains(got, "SCAINER_REDACT_") {
		t.Fatalf("placeholder was not restored across split SSE chunks: %s", got)
	}
	if !strings.Contains(got, "Acme Corp!") {
		t.Fatalf("expected restored value 'Acme Corp!' in SSE output, got: %s", got)
	}
}

func TestPlaceholderNotRestoredWhenDisabled(t *testing.T) {
	gw, _ := newPlaceholderHarness(t, false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"content":[{"type":"text","text":"Reply for SCAINER_REDACT_CLIENT_001"}]}`)
	})

	resp, err := http.Post(gw.URL+"/v1/messages", "application/json", strings.NewReader(`{"messages":[{"role":"user","content":"Acme Corp"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)

	if strings.Contains(string(out), "Acme Corp") || !strings.Contains(string(out), "SCAINER_REDACT_CLIENT_001") {
		t.Fatalf("placeholder should remain un-restored when restore_in_response=false, got: %s", out)
	}
}
