package mcpproxy

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
)

const maxHTTPBodyBytes = 10 << 20 // 10 MiB

// NewHTTPProxy returns an HTTP/SSE reverse proxy for a remote MCP server that
// enforces insp on JSON-RPC requests and JSON/SSE responses.
func NewHTTPProxy(upstream string, insp *Inspector) (http.Handler, error) {
	if err := insp.CheckServer(); err != nil {
		return nil, err
	}
	target, err := url.Parse(upstream)
	if err != nil {
		return nil, err
	}

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			// Without the client's Accept-Encoding, the transport negotiates
			// gzip itself and hands back a decoded body, so a client offering
			// br or zstd does not cause responses that cannot be scanned.
			pr.Out.Header.Del("Accept-Encoding")
		},
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			return inspectHTTPResponse(resp, insp)
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHTTPBodyBytes))
			_ = r.Body.Close()
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = w.Write(jsonRPCError(nil, errCodeRequestBlocked, "MCP request exceeds scan limit"))
				return
			}
			decoded, err := decodeBytes(contentEncoding(r.Header), b)
			switch {
			case err == nil:
				b = decoded
				r.Header.Del("Content-Encoding")
			case insp.reportUnscannable("mcp-request"):
				status := http.StatusBadRequest
				if errors.Is(err, errUnsupportedEncoding) {
					status = http.StatusUnsupportedMediaType
				} else if errors.Is(err, errBodyTooLarge) {
					status = http.StatusRequestEntityTooLarge
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write(jsonRPCError(nil, errCodeRequestBlocked, "Blocked by scainer policy: MCP request cannot be scanned: "+err.Error()))
				return
			}
			if err == nil && len(bytes.TrimSpace(b)) > 0 {
				dec := insp.InspectRequest(b)
				if dec.BlockReply != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(dec.BlockReply)
					_, _ = w.Write([]byte{'\n'})
					return
				}
				b = dec.Forward
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
			r.ContentLength = int64(len(b))
			r.Header.Set("Content-Length", strconv.Itoa(len(b)))
		}
		rp.ServeHTTP(w, r)
	}), nil
}

// inspectHTTPResponse enforces insp on an upstream response. In enforce mode a
// response that cannot be decoded for scanning is replaced, never forwarded.
func inspectHTTPResponse(resp *http.Response, insp *Inspector) error {
	if resp.StatusCode < 200 || resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	enc := contentEncoding(resp.Header)

	if strings.Contains(ct, "text/event-stream") {
		if !supportedEncoding(enc) {
			if insp.reportUnscannable("mcp-response") {
				blockUnscannable(resp, errUnsupportedEncoding)
			}
			return nil
		}
		src := resp.Body
		if enc != "" {
			src = &lazyDecoder{enc: enc, src: resp.Body}
		}
		resp.Body = newMCPSSEBody(src, insp)
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		return nil
	}

	// Error statuses are scanned whatever their type: upstream failures often
	// come back as plain text or HTML.
	isError := resp.StatusCode >= 300
	if !isError && !strings.Contains(ct, "application/json") {
		return nil
	}

	src := resp.Body
	wire, err := io.ReadAll(io.LimitReader(src, maxHTTPBodyBytes+1))
	if err == nil && len(wire) == 0 {
		return nil // e.g. a reply to HEAD, whose headers describe an absent body
	}
	body := wire
	switch {
	case err != nil:
		err = errUndecodableBody
	case len(wire) > maxHTTPBodyBytes:
		err = errBodyTooLarge
	default:
		body, err = decodeBytes(enc, wire)
	}
	if err != nil {
		if insp.reportUnscannable("mcp-response") {
			blockUnscannable(resp, err)
			return nil
		}
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(wire), src), src}
		return nil
	}
	_ = src.Close()

	var dec Decision
	if isError {
		dec = insp.inspectErrorBody(body)
	} else {
		dec = insp.InspectResponse(body)
	}
	if dec.Outcome == "blocked" {
		if len(dec.Forward) == 0 { // everything was dropped, but JSON needs a body
			dec.Forward = jsonRPCError(nil, errCodeResponseBlocked, "Blocked by scainer policy")
		}
		resp.Header.Set("Content-Type", "application/json")
	}
	resp.Header.Del("Content-Encoding")
	setResponseBody(resp, dec.Forward)
	return nil
}

func blockUnscannable(resp *http.Response, reason error) {
	_ = resp.Body.Close()
	resp.StatusCode = http.StatusBadGateway
	resp.Status = strconv.Itoa(resp.StatusCode) + " " + http.StatusText(resp.StatusCode)
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Del("Content-Encoding")
	setResponseBody(resp, jsonRPCError(nil, errCodeResponseBlocked, "Blocked by scainer policy: MCP response cannot be scanned: "+reason.Error()))
}

func setResponseBody(resp *http.Response, b []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
}

type mcpSSEBody struct {
	src  io.ReadCloser
	br   *bufio.Reader
	insp *Inspector
	out  bytes.Buffer
	eof  bool
}

func newMCPSSEBody(src io.ReadCloser, insp *Inspector) *mcpSSEBody {
	return &mcpSSEBody{src: src, br: bufio.NewReader(src), insp: insp}
}

func (s *mcpSSEBody) Close() error { return s.src.Close() }

func (s *mcpSSEBody) Read(p []byte) (int, error) {
	for s.out.Len() == 0 {
		if s.eof {
			return 0, io.EOF
		}
		if err := s.nextEvent(); err != nil {
			if errors.Is(err, io.EOF) {
				s.eof = true
				if s.out.Len() == 0 {
					return 0, io.EOF
				}
				break
			}
			return 0, err
		}
	}
	return s.out.Read(p)
}

func (s *mcpSSEBody) nextEvent() error {
	var raw bytes.Buffer
	var headers []string
	var dataLines []string

	for {
		line, err := s.br.ReadString('\n')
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
				headers = append(headers, trimmed)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if raw.Len() == 0 {
					return io.EOF
				}
				s.eof = true
				break
			}
			return err
		}
	}

	payload := strings.Join(dataLines, "\n")
	if payload == "" {
		s.out.Write(raw.Bytes())
		return nil
	}
	dec := s.insp.InspectResponse([]byte(payload))
	if dec.Outcome == "clean" || dec.Outcome == "dry-run" {
		s.out.Write(raw.Bytes())
		return nil
	}
	for _, h := range headers {
		s.out.WriteString(h)
		s.out.WriteByte('\n')
	}
	if len(dec.Forward) == 0 {
		// Dropped. Keep the other fields: an id still marks the resume point.
		s.out.WriteByte('\n')
		return nil
	}
	for _, line := range strings.Split(string(dec.Forward), "\n") {
		s.out.WriteString("data: ")
		s.out.WriteString(line)
		s.out.WriteByte('\n')
	}
	s.out.WriteByte('\n')
	return nil
}
