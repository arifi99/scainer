package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"scainer/internal/engine"
	"scainer/internal/policy"
)

type apiFormat string

const (
	formatAnthropic       apiFormat = "anthropic"
	formatOpenAIChat      apiFormat = "openai-chat"
	formatOpenAIResponses apiFormat = "openai-responses"
	formatGeneric         apiFormat = "generic"
)

func detectFormat(prefix string) apiFormat {
	switch {
	case strings.HasPrefix(prefix, "/v1/messages"):
		return formatAnthropic
	case strings.HasPrefix(prefix, "/v1/chat/completions"):
		return formatOpenAIChat
	case strings.HasPrefix(prefix, "/v1/responses"):
		return formatOpenAIResponses
	default:
		return formatGeneric
	}
}

var skipKeys = map[string]bool{
	"model":           true,
	"role":            true,
	"type":            true,
	"id":              true,
	"call_id":         true,
	"tool_use_id":     true,
	"tool_call_id":    true,
	"media_type":      true,
	"encoding_format": true,
	"object":          true,
	"finish_reason":   true,
	"stop_reason":     true,
}

type jsonScanner struct {
	eng     *engine.Engine
	vault   *engine.Vault
	format  apiFormat
	res     engine.Result
	mutated bool
}

// scanJSON decodes body as JSON (preserving unknown fields and numeric
// precision), scans all text leaves (including double-encoded OpenAI tool
// arguments), and re-marshals only when enforced redaction mutated a value.
func scanJSON(body []byte, format apiFormat, eng *engine.Engine, vault *engine.Vault) (engine.Result, []byte, error) {
	root, err := decodeJSONValue(body)
	if err != nil {
		return engine.Result{}, nil, err
	}

	js := &jsonScanner{
		eng:    eng,
		vault:  vault,
		format: format,
	}
	root = js.walk(root)

	if js.res.Enforced && js.res.Action == policy.ActionRedact && js.mutated {
		rewritten, err := json.Marshal(root)
		if err != nil {
			return engine.Result{}, nil, err
		}
		return js.res, rewritten, nil
	}
	return js.res, nil, nil
}

// restoreJSON walks decoded JSON strings (including nested OpenAI arguments)
// and replaces any vaulted placeholders with their original values.
func restoreJSON(body []byte, format apiFormat, vault *engine.Vault) ([]byte, bool, error) {
	if vault == nil || vault.Len() == 0 || !bytes.Contains(body, []byte(engine.PlaceholderPrefix)) {
		return body, false, nil
	}
	root, err := decodeJSONValue(body)
	if err != nil {
		return nil, false, err
	}
	mutated := false
	var walkRestore func(v any) any
	walkRestore = func(v any) any {
		switch val := v.(type) {
		case string:
			restored := vault.Restore(val)
			if restored != val {
				mutated = true
			}
			return restored
		case []any:
			for i, item := range val {
				val[i] = walkRestore(item)
			}
			return val
		case map[string]any:
			for k, item := range val {
				if (format == formatOpenAIChat || format == formatOpenAIResponses) && k == "arguments" {
					if s, ok := item.(string); ok {
						if inner, err := decodeJSONValue([]byte(s)); err == nil {
							prev := mutated
							mutated = false
							inner = walkRestore(inner)
							innerMutated := mutated
							mutated = prev || innerMutated
							if innerMutated {
								if b, err := json.Marshal(inner); err == nil {
									val[k] = string(b)
								}
							}
							continue
						}
					}
				}
				val[k] = walkRestore(item)
			}
			return val
		default:
			return v
		}
	}
	root = walkRestore(root)
	if !mutated {
		return body, false, nil
	}
	out, err := json.Marshal(root)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func decodeJSONValue(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

func (js *jsonScanner) walk(v any) any {
	switch val := v.(type) {
	case string:
		return js.scanString(val)
	case []any:
		for i, item := range val {
			val[i] = js.walk(item)
		}
		return val
	case map[string]any:
		isBase64Source := false
		if typ, ok := val["type"].(string); ok && typ == "base64" {
			isBase64Source = true
		}
		for k, item := range val {
			if skipKeys[k] {
				continue
			}
			if isBase64Source && k == "data" {
				continue
			}
			if k == "url" {
				if s, ok := item.(string); ok && strings.HasPrefix(s, "data:image/") {
					continue
				}
			}
			if (js.format == formatOpenAIChat || js.format == formatOpenAIResponses) && k == "arguments" {
				if s, ok := item.(string); ok {
					val[k] = js.scanArgumentsString(s)
					continue
				}
			}
			val[k] = js.walk(item)
		}
		return val
	default:
		return v
	}
}

func (js *jsonScanner) scanArgumentsString(s string) string {
	inner, err := decodeJSONValue([]byte(s))
	if err != nil {
		return js.scanString(s)
	}
	prevMutated := js.mutated
	js.mutated = false
	inner = js.walk(inner)
	innerMutated := js.mutated
	js.mutated = prevMutated || innerMutated

	if innerMutated && js.res.Enforced && js.res.Action == policy.ActionRedact {
		if b, err := json.Marshal(inner); err == nil {
			return string(b)
		}
	}
	return s
}

func (js *jsonScanner) scanString(s string) string {
	r := js.eng.ScanWithVault(s, js.vault)
	js.res.Enforced = r.Enforced
	if len(r.Matches) == 0 {
		return s
	}
	js.res.Matches = append(js.res.Matches, r.Matches...)
	if actionRank(r.Action) > actionRank(js.res.Action) {
		js.res.Action = r.Action
	}
	if r.Enforced && r.Action == policy.ActionRedact && r.Redacted != s {
		js.mutated = true
		return r.Redacted
	}
	return s
}

func actionRank(a string) int {
	switch a {
	case policy.ActionBlock:
		return 4
	case policy.ActionRedact:
		return 3
	case policy.ActionWarn:
		return 2
	case policy.ActionLog:
		return 1
	default:
		return 0
	}
}
