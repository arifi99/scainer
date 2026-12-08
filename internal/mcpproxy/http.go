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
		},
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return nil
			}
			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			if strings.Contains(ct, "text/event-stream") {
				resp.Body = newMCPSSEBody(resp.Body, insp)
				resp.Header.Del("Content-Length")
				resp.ContentLength = -1
				return nil
			}
			if strings.Contains(ct, "application/json") {
				defer func() { _ = resp.Body.Close() }()
				b, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes+1))
				if err != nil || int64(len(b)) > maxHTTPBodyBytes {
					return nil
				}
				dec := insp.InspectResponse(b)
				resp.Body = io.NopCloser(bytes.NewReader(dec.Forward))
				resp.ContentLength = int64(len(dec.Forward))
				resp.Header.Set("Content-Length", strconv.Itoa(len(dec.Forward)))
			}
			return nil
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
			if len(bytes.TrimSpace(b)) > 0 {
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
	s.out.WriteString("data: ")
	s.out.Write(dec.Forward)
	s.out.WriteString("\n\n")
	return nil
}
