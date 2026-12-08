package gateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"scainer/internal/audit"
	"scainer/internal/engine"
	"scainer/internal/policy"
)

const (
	sseOverlapBytes   = 256
	sseMaxWindowBytes = 1024
)

func decodeReader(body io.ReadCloser, enc string, maxBytes int64) ([]byte, error) {
	if body == nil || body == http.NoBody {
		return nil, nil
	}
	defer func() { _ = body.Close() }()

	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "identity":
		return readBounded(body, maxBytes, errBodyTooLarge)
	case "gzip":
		gz, err := gzip.NewReader(io.LimitReader(body, maxBytes+1))
		if err != nil {
			return nil, errInvalidCompressedBody
		}
		defer func() { _ = gz.Close() }()
		return readBounded(gz, maxBytes, errInvalidCompressedBody)
	case "deflate":
		zr, err := zlib.NewReader(io.LimitReader(body, maxBytes+1))
		if err != nil {
			return nil, errInvalidCompressedBody
		}
		defer func() { _ = zr.Close() }()
		return readBounded(zr, maxBytes, errInvalidCompressedBody)
	default:
		return nil, errUnsupportedEncoding
	}
}

func (g *Gateway) modifyResponse(resp *http.Response, format apiFormat) error {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	reqPath := ""
	var vault *engine.Vault
	if resp.Request != nil {
		if resp.Request.URL != nil {
			reqPath = resp.Request.URL.Path
		}
		vault, _ = resp.Request.Context().Value(vaultCtxKey{}).(*engine.Vault)
	}

	if strings.Contains(ct, "text/event-stream") {
		src := resp.Body
		switch enc {
		case "", "identity":
		case "gzip":
			gz, err := gzip.NewReader(src)
			if err != nil {
				setErrorResponse(resp, format, http.StatusBadGateway, "invalid_encoding", "upstream SSE gzip stream could not be decoded")
				return nil
			}
			src = &wrappedReadCloser{Reader: gz, closers: []io.Closer{gz, src}}
			resp.Header.Del("Content-Encoding")
		case "deflate":
			zr, err := zlib.NewReader(src)
			if err != nil {
				setErrorResponse(resp, format, http.StatusBadGateway, "invalid_encoding", "upstream SSE deflate stream could not be decoded")
				return nil
			}
			src = &wrappedReadCloser{Reader: zr, closers: []io.Closer{zr, src}}
			resp.Header.Del("Content-Encoding")
		default:
			setErrorResponse(resp, format, http.StatusBadGateway, "unscannable_response", "upstream SSE Content-Encoding "+enc+" is not supported")
			return nil
		}

		resp.Body = newSSEScanReader(src, g.eng, g.log, format, reqPath, vault)
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		return nil
	}

	if strings.Contains(ct, "application/json") {
		body, err := decodeReader(resp.Body, enc, maxBodyBytes)
		if err != nil {
			switch {
			case errors.Is(err, errUnsupportedEncoding):
				setErrorResponse(resp, format, http.StatusBadGateway, "unscannable_response", "upstream Content-Encoding "+enc+" is not supported")
			case errors.Is(err, errBodyTooLarge):
				setErrorResponse(resp, format, http.StatusBadGateway, "response_too_large", "upstream response exceeds scan limit")
			default:
				setErrorResponse(resp, format, http.StatusBadGateway, "invalid_response", "upstream response could not be decoded")
			}
			return nil
		}

		var (
			res       engine.Result
			rewritten []byte
		)
		if len(bytes.TrimSpace(body)) > 0 {
			res, rewritten, err = scanJSON(body, format, g.eng, nil)
			if err != nil {
				res = g.eng.Scan(string(body))
			}
		}

		outcome := resultOutcome(res)
		if !res.Clean() {
			g.log.Log(audit.Event{
				Surface: "gateway-response", Path: reqPath, Action: res.Action,
				Enforced: res.Enforced, Outcome: outcome,
				RuleIDs: res.RuleIDs(), Matches: len(res.Matches),
			})
		}

		switch outcome {
		case "blocked":
			setErrorResponse(resp, format, http.StatusForbidden, "policy_violation",
				"Response blocked by policy. Rules: "+strings.Join(res.RuleIDs(), ", ")+".")
			return nil
		case "redacted":
			if rewritten != nil {
				body = rewritten
			} else {
				body = []byte(res.Redacted)
			}
		}

		if vault != nil && vault.Len() > 0 {
			if restored, changed, err := restoreJSON(body, format, vault); err == nil && changed {
				body = restored
			}
		}

		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		resp.Header.Del("Content-Encoding")
	}

	return nil
}

func setErrorResponse(resp *http.Response, format apiFormat, status int, typ, msg string) {
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	payload := formatErrorJSON(format, typ, msg)
	resp.StatusCode = status
	resp.Status = strconv.Itoa(status) + " " + http.StatusText(status)
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(payload)))
	resp.ContentLength = int64(len(payload))
	resp.Body = io.NopCloser(bytes.NewReader(payload))
}

type wrappedReadCloser struct {
	io.Reader
	closers []io.Closer
}

func (w *wrappedReadCloser) Close() error {
	var firstErr error
	for _, c := range w.closers {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

type sseScanReader struct {
	src             io.ReadCloser
	br              *bufio.Reader
	eng             *engine.Engine
	log             *audit.Logger
	format          apiFormat
	path            string
	vault           *engine.Vault
	window          string
	restoreHoldback string
	out             bytes.Buffer
	terminated      bool
	eof             bool
}

func newSSEScanReader(src io.ReadCloser, eng *engine.Engine, log *audit.Logger, format apiFormat, path string, vault *engine.Vault) *sseScanReader {
	return &sseScanReader{
		src:    src,
		br:     bufio.NewReader(src),
		eng:    eng,
		log:    log,
		format: format,
		path:   path,
		vault:  vault,
	}
}

func (r *sseScanReader) Close() error {
	return r.src.Close()
}

func (r *sseScanReader) Read(p []byte) (int, error) {
	for r.out.Len() == 0 {
		if r.terminated || r.eof {
			return 0, io.EOF
		}
		if err := r.readNextEvent(); err != nil {
			if errors.Is(err, io.EOF) {
				r.eof = true
				if r.out.Len() == 0 {
					return 0, io.EOF
				}
				break
			}
			return 0, err
		}
	}
	return r.out.Read(p)
}

func (r *sseScanReader) readNextEvent() error {
	var raw bytes.Buffer
	var headerLines []string
	var dataLines []string

	for {
		line, err := r.br.ReadString('\n')
		if len(line) > 0 {
			raw.WriteString(line)
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				break
			}
			if strings.HasPrefix(trimmed, "data:") {
				val := strings.TrimPrefix(trimmed, "data:")
				val = strings.TrimPrefix(val, " ")
				dataLines = append(dataLines, val)
			} else {
				headerLines = append(headerLines, trimmed)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if raw.Len() == 0 {
					return io.EOF
				}
				r.eof = true
				break
			}
			return err
		}
	}

	dataPayload := strings.Join(dataLines, "\n")
	if dataPayload == "" || dataPayload == "[DONE]" {
		if dataPayload == "[DONE]" && r.restoreHoldback != "" && r.vault != nil {
			r.flushHoldbackEvent()
		}
		r.out.Write(raw.Bytes())
		return nil
	}

	parsed, err := decodeJSONValue([]byte(dataPayload))
	if err != nil {
		r.out.Write(raw.Bytes())
		return nil
	}

	mutated, blocked := r.scanSSEPayload(parsed)
	if blocked {
		return nil
	}
	if !mutated {
		r.out.Write(raw.Bytes())
		return nil
	}

	rewritten, err := json.Marshal(parsed)
	if err != nil {
		r.out.Write(raw.Bytes())
		return nil
	}
	for _, h := range headerLines {
		r.out.WriteString(h)
		r.out.WriteByte('\n')
	}
	r.out.WriteString("data: ")
	r.out.Write(rewritten)
	r.out.WriteString("\n\n")
	return nil
}

func (r *sseScanReader) scanSSEPayload(root any) (mutated bool, blocked bool) {
	m, ok := root.(map[string]any)
	if !ok {
		return false, false
	}

	visit := func(container map[string]any, key string) bool {
		s, ok := container[key].(string)
		if !ok || s == "" {
			return false
		}
		next, changed, isBlocked := r.scanDelta(s)
		if isBlocked {
			blocked = true
			return true
		}
		if r.vault != nil && r.vault.Len() > 0 {
			combined := r.restoreHoldback + next
			restored := r.vault.Restore(combined)
			safe, holdback := r.vault.SplitIncompletePlaceholder(restored)
			r.restoreHoldback = holdback
			if safe != s {
				container[key] = safe
				mutated = true
			}
			return false
		}
		if changed {
			container[key] = next
			mutated = true
		}
		return false
	}

	switch r.format {
	case formatAnthropic:
		if delta, ok := m["delta"].(map[string]any); ok {
			for _, k := range []string{"text", "partial_json", "thinking"} {
				if visit(delta, k) {
					return mutated, true
				}
			}
		}
	case formatOpenAIChat:
		if choices, ok := m["choices"].([]any); ok {
			for _, c := range choices {
				cm, ok := c.(map[string]any)
				if !ok {
					continue
				}
				delta, ok := cm["delta"].(map[string]any)
				if !ok {
					continue
				}
				if visit(delta, "content") {
					return mutated, true
				}
				if tcs, ok := delta["tool_calls"].([]any); ok {
					for _, tc := range tcs {
						tcm, ok := tc.(map[string]any)
						if !ok {
							continue
						}
						if fn, ok := tcm["function"].(map[string]any); ok {
							if visit(fn, "arguments") {
								return mutated, true
							}
						}
					}
				}
			}
		}
	case formatOpenAIResponses:
		if visit(m, "delta") {
			return mutated, true
		}
	default:
		if delta, ok := m["delta"].(map[string]any); ok {
			if visit(delta, "text") {
				return mutated, true
			}
		}
		if visit(m, "text") {
			return mutated, true
		}
	}

	return mutated, false
}

func (r *sseScanReader) scanDelta(delta string) (out string, mutated bool, blocked bool) {
	prevLen := len(r.window)
	r.window += delta
	res := r.eng.Scan(r.window)

	var newMatches []engine.Match
	strongestAction := ""
	ruleSet := map[string]struct{}{}
	for _, m := range res.Matches {
		if m.End > prevLen {
			newMatches = append(newMatches, m)
			ruleSet[m.RuleID] = struct{}{}
			if actionRank(m.Action) > actionRank(strongestAction) {
				strongestAction = m.Action
			}
		}
	}

	if len(newMatches) > 0 {
		ruleIDs := make([]string, 0, len(ruleSet))
		for id := range ruleSet {
			ruleIDs = append(ruleIDs, id)
		}
		sort.Strings(ruleIDs)

		newRes := engine.Result{
			Action:   strongestAction,
			Enforced: res.Enforced,
			Matches:  newMatches,
		}
		outcome := resultOutcome(newRes)
		r.log.Log(audit.Event{
			Surface: "gateway-response", Path: r.path, Action: strongestAction,
			Enforced: res.Enforced, Outcome: outcome,
			RuleIDs: ruleIDs, Matches: len(newMatches),
		})

		switch outcome {
		case "blocked":
			r.emitSSEError(ruleIDs)
			r.terminated = true
			_ = r.src.Close()
			return delta, false, true
		case "redacted":
			redacted := redactDeltaSuffix(delta, prevLen, newMatches)
			r.trimWindow()
			return redacted, redacted != delta, false
		}
	}

	r.trimWindow()
	return delta, false, false
}

func (r *sseScanReader) flushHoldbackEvent() {
	flushed := r.vault.Restore(r.restoreHoldback)
	r.restoreHoldback = ""
	if flushed == "" {
		return
	}
	var ev map[string]any
	switch r.format {
	case formatAnthropic:
		ev = map[string]any{"type": "content_block_delta", "delta": map[string]any{"type": "text_delta", "text": flushed}}
	case formatOpenAIChat:
		ev = map[string]any{"choices": []any{map[string]any{"delta": map[string]any{"content": flushed}}}}
	case formatOpenAIResponses:
		ev = map[string]any{"type": "response.output_text.delta", "delta": flushed}
	default:
		ev = map[string]any{"text": flushed}
	}
	b, _ := json.Marshal(ev)
	r.out.WriteString("data: ")
	r.out.Write(b)
	r.out.WriteString("\n\n")
}

func (r *sseScanReader) trimWindow() {
	if len(r.window) > sseMaxWindowBytes {
		r.window = r.window[len(r.window)-sseOverlapBytes:]
	}
}

func (r *sseScanReader) emitSSEError(ruleIDs []string) {
	msg := "Response blocked by policy. Rules: " + strings.Join(ruleIDs, ", ") + "."
	payload := formatErrorJSON(r.format, "policy_violation", msg)
	switch r.format {
	case formatOpenAIChat, formatOpenAIResponses:
		r.out.WriteString("data: ")
		r.out.Write(payload)
		r.out.WriteString("\n\ndata: [DONE]\n\n")
	default:
		r.out.WriteString("event: error\ndata: ")
		r.out.Write(payload)
		r.out.WriteString("\n\n")
	}
}

func redactDeltaSuffix(delta string, prevLen int, matches []engine.Match) string {
	type span struct {
		start, end int
		ruleID     string
	}
	var spans []span
	for _, m := range matches {
		if m.Action != policy.ActionRedact {
			continue
		}
		s := m.Start - prevLen
		if s < 0 {
			s = 0
		}
		e := m.End - prevLen
		if e > len(delta) {
			e = len(delta)
		}
		if s < e {
			spans = append(spans, span{start: s, end: e, ruleID: m.RuleID})
		}
	}
	if len(spans) == 0 {
		return delta
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })

	var b strings.Builder
	pos := 0
	for _, sp := range spans {
		if sp.start < pos {
			if sp.end > pos {
				pos = sp.end
			}
			continue
		}
		b.WriteString(delta[pos:sp.start])
		b.WriteString("[REDACTED:")
		b.WriteString(sp.ruleID)
		b.WriteByte(']')
		pos = sp.end
	}
	b.WriteString(delta[pos:])
	return b.String()
}
