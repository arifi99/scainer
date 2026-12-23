package gateway

import (
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/klauspost/compress/zstd"
)

var (
	errUnsupportedEncoding   = errors.New("unsupported content-encoding")
	errBodyTooLarge          = errors.New("request body exceeds scan limit")
	errInvalidCompressedBody = errors.New("invalid compressed request body")
)

// decodeBody reads and optionally decompresses r.Body, enforcing maxBytes on
// both the compressed wire payload and the decompressed output (zip-bomb safe).
// Unknown Content-Encoding values are rejected fail-closed.
func decodeBody(r *http.Request, maxBytes int64) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	defer func() { _ = r.Body.Close() }()

	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	switch enc {
	case "", "identity":
		return readBounded(r.Body, maxBytes, errBodyTooLarge)
	case "gzip":
		gz, err := gzip.NewReader(io.LimitReader(r.Body, maxBytes+1))
		if err != nil {
			return nil, errInvalidCompressedBody
		}
		defer func() { _ = gz.Close() }()
		return readBounded(gz, maxBytes, errInvalidCompressedBody)
	case "deflate":
		zr, err := zlib.NewReader(io.LimitReader(r.Body, maxBytes+1))
		if err != nil {
			return nil, errInvalidCompressedBody
		}
		defer func() { _ = zr.Close() }()
		return readBounded(zr, maxBytes, errInvalidCompressedBody)
	case "zstd":
		// Codex sends zstd bodies when signed in with a ChatGPT account.
		zd, err := zstd.NewReader(io.LimitReader(r.Body, maxBytes+1),
			zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(uint64(maxBytes))) //nolint:gosec // positive constant limit
		if err != nil {
			return nil, errInvalidCompressedBody
		}
		defer zd.Close()
		return readBounded(zd, maxBytes, errInvalidCompressedBody)
	default:
		return nil, errUnsupportedEncoding
	}
}

func readBounded(r io.Reader, maxBytes int64, readErr error) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, readErr
	}
	if int64(len(b)) > maxBytes {
		return nil, errBodyTooLarge
	}
	return b, nil
}
