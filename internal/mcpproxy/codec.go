package mcpproxy

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"
)

var (
	errUnsupportedEncoding = errors.New("unsupported Content-Encoding")
	errBodyTooLarge        = errors.New("body exceeds scan limit")
	errUndecodableBody     = errors.New("body could not be decoded")
)

// contentEncoding returns the normalized Content-Encoding, or "" for identity.
// Stacked encodings stay comma-joined, so they are rejected as unsupported.
func contentEncoding(h http.Header) string {
	enc := strings.ToLower(strings.TrimSpace(strings.Join(h.Values("Content-Encoding"), ",")))
	if enc == "identity" {
		return ""
	}
	return enc
}

func supportedEncoding(enc string) bool {
	return enc == "" || enc == "gzip" || enc == "x-gzip" || enc == "deflate"
}

func newDecoder(enc string, r io.Reader) (io.Reader, error) {
	switch enc {
	case "":
		return r, nil
	case "gzip", "x-gzip":
		return gzip.NewReader(r)
	case "deflate":
		return zlib.NewReader(r)
	default:
		return nil, errUnsupportedEncoding
	}
}

// decodeBytes decompresses wire, bounding the output so that a small
// compressed body cannot expand past the scan limit.
func decodeBytes(enc string, wire []byte) ([]byte, error) {
	if !supportedEncoding(enc) {
		return nil, errUnsupportedEncoding
	}
	if enc == "" || len(wire) == 0 {
		return wire, nil
	}
	dec, err := newDecoder(enc, bytes.NewReader(wire))
	if err != nil {
		return nil, errUndecodableBody
	}
	b, err := io.ReadAll(io.LimitReader(dec, maxHTTPBodyBytes+1))
	if err != nil {
		return nil, errUndecodableBody
	}
	if len(b) > maxHTTPBodyBytes {
		return nil, errBodyTooLarge
	}
	return b, nil
}

// lazyDecoder decompresses src, reading the compression header on first Read.
// Reading it eagerly would hold back the response headers of an event stream
// until its first event arrives.
type lazyDecoder struct {
	enc string
	src io.ReadCloser
	dec io.Reader
}

func (l *lazyDecoder) Read(p []byte) (int, error) {
	if l.dec == nil {
		dec, err := newDecoder(l.enc, l.src)
		if err != nil {
			return 0, err
		}
		l.dec = dec
	}
	return l.dec.Read(p)
}

func (l *lazyDecoder) Close() error { return l.src.Close() }
