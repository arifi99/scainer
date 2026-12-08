package gateway

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/policy"
)

func mustFuzzEngine(tb testing.TB) *engine.Engine {
	tb.Helper()
	p, err := policy.Parse([]byte(`
version: 1
mode: enforce
redaction:
  mode: placeholder
  restore_in_response: true
rules:
  - id: client
    type: keywords
    keywords: ["Acme Corp"]
    action: redact
`))
	if err != nil {
		tb.Fatal(err)
	}
	eng, err := engine.New(p)
	if err != nil {
		tb.Fatal(err)
	}
	return eng
}

func FuzzScanJSON(f *testing.F) {
	f.Add([]byte(`{"model":"claude","messages":[{"role":"user","content":"Hello Acme Corp"}]}`))
	f.Add([]byte(`{"messages":[{"role":"assistant","tool_calls":[{"function":{"arguments":"{\"org\":\"Acme Corp\"}"}}]}]}`))
	f.Add([]byte(`{"instructions":"test","input":[{"type":"function_call","arguments":"{\"k\":\"v\"}"}]}`))
	f.Add([]byte(`{"broken": [`))
	f.Add([]byte(`{"messages":[{"content":"\u0067hp_` + strings.Repeat("a", 36) + `"}]}`))

	eng := mustFuzzEngine(f)
	formats := []apiFormat{formatAnthropic, formatOpenAIChat, formatOpenAIResponses}

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, fm := range formats {
			vault := engine.NewVault()
			_, rewritten, err := scanJSON(data, fm, eng, vault)
			if err == nil && rewritten != nil && !json.Valid(rewritten) {
				t.Fatalf("scanJSON produced invalid JSON for format %s: %s", fm, rewritten)
			}
		}
	})
}

func FuzzSSEScanReader(f *testing.F) {
	f.Add([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Hello Acme \"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"Corp\"}}]}\n\ndata: [DONE]\n\n"))
	f.Add([]byte("event: content_block_delta\ndata: {\"delta\":{\"text\":\"ghp_aaaa\"}}\n\n"))
	f.Add([]byte("data: not-json\n\n"))
	f.Add([]byte("random bytes without newlines"))

	eng := mustFuzzEngine(f)
	log := audit.NewWriter(io.Discard)

	f.Fuzz(func(t *testing.T, data []byte) {
		r := newSSEScanReader(io.NopCloser(bytes.NewReader(data)), eng, log, formatOpenAIChat, "/v1/chat/completions", nil)
		_, _ = io.ReadAll(r)
		_ = r.Close()
	})
}

func FuzzDecodeBody(f *testing.F) {
	var gzBuf, flBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte(`{"hello":"world"}`))
	_ = zw.Close()
	fw := zlib.NewWriter(&flBuf)
	_, _ = fw.Write([]byte(`{"hello":"world"}`))
	_ = fw.Close()

	f.Add([]byte(`{"hello":"world"}`))
	f.Add(gzBuf.Bytes())
	f.Add(flBuf.Bytes())
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00})

	encodings := []string{"", "gzip", "deflate"}
	const limit = 1024

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, enc := range encodings {
			req, _ := http.NewRequest("POST", "http://localhost/v1/messages", bytes.NewReader(data))
			if enc != "" {
				req.Header.Set("Content-Encoding", enc)
			}
			out, err := decodeBody(req, limit)
			if err == nil && len(out) > limit {
				t.Fatalf("decodeBody exceeded limit %d: got %d", limit, len(out))
			}
		}
	})
}
