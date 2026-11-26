// Package gateway is a policy-enforcing reverse proxy for LLM APIs. Agents
// that support a custom base URL point at it instead of the provider.
//
// Current scope: request-side scanning of the raw request body. Response
// scanning and per-API message parsing are planned (see README).
package gateway

import (
	"bytes"
	"encoding/json"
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

type route struct {
	prefix string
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
		g.routes = append(g.routes, route{
			prefix: rt.Prefix,
			proxy: &httputil.ReverseProxy{
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.SetURL(target)
					pr.Out.Host = target.Host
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
		writeError(w, http.StatusNotFound, "no_route", "no upstream configured for this path")
		return
	}

	if r.Body != nil && r.Body != http.NoBody {
		// Fail closed: a compressed body cannot be scanned.
		if enc := r.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			writeError(w, http.StatusUnsupportedMediaType, "unscannable_body",
				"Content-Encoding "+enc+" is not supported; send an uncompressed body")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds scan limit")
			return
		}
		_ = r.Body.Close()

		res := g.eng.Scan(string(body))
		outcome := "allowed"
		switch {
		case res.Clean():
			outcome = "clean"
		case !res.Enforced:
			outcome = "dry-run"
		case res.Action == policy.ActionBlock:
			outcome = "blocked"
		case res.Action == policy.ActionRedact:
			outcome = "redacted"
		}
		if !res.Clean() {
			g.log.Log(audit.Event{
				Surface: "gateway", Path: r.URL.Path, Action: res.Action,
				Enforced: res.Enforced, Outcome: outcome,
				RuleIDs: res.RuleIDs(), Matches: len(res.Matches),
			})
		}

		switch outcome {
		case "blocked":
			writeError(w, http.StatusForbidden, "policy_violation",
				"Blocked by policy. Rules: "+strings.Join(res.RuleIDs(), ", ")+". Remove the sensitive content and retry.")
			return
		case "redacted":
			body = []byte(res.Redacted)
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

func writeError(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":  "error",
		"error": map[string]string{"type": typ, "message": msg},
	})
}
