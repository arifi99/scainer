// Package gateway is a policy-enforcing reverse proxy for LLM APIs. Agents
// that support a custom base URL point at it instead of the provider.
//
// Scope: structured per-API request and response parsing (Anthropic Messages,
// OpenAI Chat Completions, OpenAI Responses), streaming SSE chunk-window
// scanning, bounded gzip/deflate/zstd decompression, and fail-closed WebSocket
// rejection.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/policy"
)

const maxBodyBytes = 10 << 20 // 10 MiB

type vaultCtxKey struct{}

type route struct {
	prefix string
	format apiFormat
	proxy  *httputil.ReverseProxy
}

type Gateway struct {
	eng    *engine.Engine
	log    *audit.Logger
	routes []route // longest prefix first
}

func New(p *policy.Policy, eng *engine.Engine, log *audit.Logger) (*Gateway, error) {
	g := &Gateway{eng: eng, log: log}
	for _, rt := range p.Gateway.Routes {
		target, err := url.Parse(rt.Upstream)
		if err != nil {
			return nil, err
		}
		format := detectFormat(rt.Prefix)
		g.routes = append(g.routes, route{
			prefix: rt.Prefix,
			format: format,
			proxy: &httputil.ReverseProxy{
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.SetURL(target)
					pr.Out.Host = target.Host
					// Agents offer br and zstd, which response scanning cannot
					// read. Without this header the transport negotiates gzip
					// and decodes it, so responses always arrive scannable.
					pr.Out.Header.Del("Accept-Encoding")
				},
				ModifyResponse: func(resp *http.Response) error {
					return g.modifyResponse(resp, format)
				},
				FlushInterval: -1, // stream SSE responses immediately
			},
		})
	}
	sort.Slice(g.routes, func(i, j int) bool { return len(g.routes[i].prefix) > len(g.routes[j].prefix) })
	return g, nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
		return
	}

	rt := g.match(r.URL.Path)
	if rt == nil {
		writeError(w, formatGeneric, http.StatusNotFound, "no_route", "no upstream configured for this path")
		return
	}

	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		g.log.Log(audit.Event{
			Surface: "gateway", Path: r.URL.Path, Action: policy.ActionBlock,
			Enforced: true, Outcome: "blocked",
			RuleIDs: []string{"websocket-disabled"}, Matches: 1,
		})
		writeError(w, rt.format, http.StatusNotImplemented, "websocket_not_supported",
			"WebSocket transport is disabled by policy; use HTTPS/SSE fallback")
		return
	}

	if r.Body != nil && r.Body != http.NoBody {
		body, err := decodeBody(r, maxBodyBytes)
		if err != nil {
			switch {
			case errors.Is(err, errUnsupportedEncoding):
				writeError(w, rt.format, http.StatusUnsupportedMediaType, "unscannable_body",
					"Content-Encoding "+r.Header.Get("Content-Encoding")+" is not supported; send identity, gzip, deflate, or zstd")
			case errors.Is(err, errInvalidCompressedBody):
				writeError(w, rt.format, http.StatusBadRequest, "invalid_encoding", "request body could not be decompressed")
			case errors.Is(err, errBodyTooLarge):
				writeError(w, rt.format, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds scan limit")
			default:
				writeError(w, rt.format, http.StatusBadRequest, "invalid_body", "request body could not be read")
			}
			return
		}
		r.Header.Del("Content-Encoding")

		var (
			vault     *engine.Vault
			res       engine.Result
			rewritten []byte
		)
		if g.eng.RedactionMode() == policy.RedactionPlaceholder {
			vault = engine.NewVault()
		}
		if len(bytes.TrimSpace(body)) > 0 {
			isJSON := rt.format != formatGeneric || strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json")
			if isJSON {
				res, rewritten, err = scanJSON(body, rt.format, g.eng, vault)
				if err != nil {
					writeError(w, rt.format, http.StatusBadRequest, "invalid_json", "request body is not valid JSON")
					return
				}
			} else {
				res = g.eng.ScanWithVault(string(body), vault)
			}
		}

		outcome := resultOutcome(res)
		if !res.Clean() {
			g.log.Log(audit.Event{
				Surface: "gateway", Path: r.URL.Path, Action: res.Action,
				Enforced: res.Enforced, Outcome: outcome,
				RuleIDs: res.RuleIDs(), Matches: len(res.Matches),
			})
		}

		switch outcome {
		case "blocked":
			writeError(w, rt.format, http.StatusForbidden, "policy_violation",
				"Blocked by policy. Rules: "+strings.Join(res.RuleIDs(), ", ")+". Remove the sensitive content and retry.")
			return
		case "redacted":
			if rewritten != nil {
				body = rewritten
			} else {
				body = []byte(res.Redacted)
			}
		}

		if g.eng.RestoreInResponse() && vault != nil && vault.Len() > 0 {
			r = r.WithContext(context.WithValue(r.Context(), vaultCtxKey{}, vault))
		}

		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}

	rt.proxy.ServeHTTP(w, r)
}

func (g *Gateway) match(path string) *route {
	for i := range g.routes {
		if strings.HasPrefix(path, g.routes[i].prefix) {
			return &g.routes[i]
		}
	}
	return nil
}

func resultOutcome(res engine.Result) string {
	switch {
	case res.Clean():
		return "clean"
	case !res.Enforced:
		return "dry-run"
	case res.Action == policy.ActionBlock:
		return "blocked"
	case res.Action == policy.ActionRedact:
		return "redacted"
	default:
		return "allowed"
	}
}

func formatErrorJSON(format apiFormat, typ, msg string) []byte {
	var payload map[string]any
	switch format {
	case formatOpenAIChat, formatOpenAIResponses:
		payload = map[string]any{
			"error": map[string]string{"message": msg, "type": typ, "code": typ},
		}
	default:
		payload = map[string]any{
			"type":  "error",
			"error": map[string]string{"type": typ, "message": msg},
		}
	}
	b, _ := json.Marshal(payload)
	return b
}

func writeError(w http.ResponseWriter, format apiFormat, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(formatErrorJSON(format, typ, msg))
	_, _ = w.Write([]byte{'\n'})
}
