// Package hookmerge has the helpers agent adapters share to add scainer hooks
// to a user's existing JSON config without losing anything in it.
package hookmerge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
)

// OwnCommand returns a pattern for the hook commands `scainer init` and
// `scainer gen` write for agent: BIN hook AGENT -policy PATH, where BIN and
// PATH may be single-quoted, optionally followed by `|| exit 2` to block when
// BIN is missing. Commands that merely mention scainer (wrapper
// scripts, pipelines) do not match, so callers leave them alone.
func OwnCommand(agent string) *regexp.Regexp {
	const word = `(?:'(?:[^']|'\\'')*'|[^\s';&|]+)`
	return regexp.MustCompile(`^` + word + ` hook ` + regexp.QuoteMeta(agent) + ` -policy ` + word + `(?: \|\| exit 2)?$`)
}

// Object is a JSON object whose values stay raw, so that keys and values this
// package knows nothing about survive a round trip.
type Object map[string]json.RawMessage

// Get decodes key into v. A missing or null key leaves v at its zero value.
func (o Object) Get(key string, v any) error {
	raw, ok := o[key]
	if !ok {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%q: %w", key, err)
	}
	return nil
}

// Child returns the object at key, or an empty one if it is missing or null.
func (o Object) Child(key string) (Object, error) {
	c := Object{}
	if err := o.Get(key, &c); err != nil {
		return nil, err
	}
	if c == nil {
		c = Object{}
	}
	return c, nil
}

// Set stores v at key.
func (o Object) Set(key string, v any) error {
	b, err := Encode(v, "")
	if err != nil {
		return err
	}
	o[key] = b
	return nil
}

// Parse reads a JSON object. Empty input and a literal null give an empty one.
func Parse(b []byte) (Object, error) {
	o := Object{}
	if len(bytes.TrimSpace(b)) == 0 {
		return o, nil
	}
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, fmt.Errorf("not a valid JSON object: %w", err)
	}
	if o == nil {
		o = Object{}
	}
	return o, nil
}

// Encode marshals without HTML escaping, so commands containing &, < or >
// stay readable.
func Encode(v any, indent string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
