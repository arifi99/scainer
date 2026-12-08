package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/policy"
)

func build15KBAnthropicPayload(includeKeyword bool) []byte {
	msgText := strings.Repeat("func processItem(id string) error { return nil }\n", 28)
	if includeKeyword {
		msgText += "Customer: Acme Corp\n"
	}
	msgs := make([]map[string]any, 0, 10)
	for i := 0; i < 10; i++ {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		msgs = append(msgs, map[string]any{
			"role":    role,
			"content": msgText,
		})
	}
	b, _ := json.Marshal(map[string]any{
		"model":    "claude-sonnet-4-20250514",
		"messages": msgs,
	})
	return b
}

func BenchmarkGatewayScanJSONClean(b *testing.B) {
	eng := mustFuzzEngine(b)
	payload := build15KBAnthropicPayload(false)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, _, err := scanJSON(payload, formatAnthropic, eng, nil)
		if err != nil || !res.Clean() {
			b.Fatalf("unexpected err=%v clean=%v", err, res.Clean())
		}
	}
}

func BenchmarkGatewayScanJSONRedact(b *testing.B) {
	eng := mustFuzzEngine(b)
	payload := build15KBAnthropicPayload(true)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		vault := engine.NewVault()
		res, rewritten, err := scanJSON(payload, formatAnthropic, eng, vault)
		if err != nil || res.Action != policy.ActionRedact || len(rewritten) == 0 {
			b.Fatalf("unexpected err=%v action=%q", err, res.Action)
		}
	}
}

func BenchmarkSSEScanReader50Chunks(b *testing.B) {
	eng := mustFuzzEngine(b)
	log := audit.NewWriter(io.Discard)
	var stream bytes.Buffer
	for i := 0; i < 50; i++ {
		stream.WriteString("data: {\"choices\":[{\"delta\":{\"content\":\"token chunk text \"}}]}\n\n")
	}
	stream.WriteString("data: [DONE]\n\n")
	raw := stream.Bytes()

	b.SetBytes(int64(len(raw)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := newSSEScanReader(io.NopCloser(bytes.NewReader(raw)), eng, log, formatOpenAIChat, "/v1/chat/completions", nil)
		_, _ = io.ReadAll(r)
		_ = r.Close()
	}
}
