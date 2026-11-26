package gateway

import (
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

type harness struct {
	gw       *httptest.Server
	hits     atomic.Int32
	lastBody atomic.Value // string
	audit    *strings.Builder
}

func newHarness(t *testing.T, mode string) *harness {
	t.Helper()
	h := &harness{audit: &strings.Builder{}}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.hits.Add(1)
		h.lastBody.Store(string(b))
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
	req.Header.Set("Content-Encoding", "gzip")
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
