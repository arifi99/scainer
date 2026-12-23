package claudecode

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
)

// scainerHook matches the hook commands GenerateSettings is given by
// `scainer init` and `scainer gen claude`: BIN hook claude -policy PATH, where
// BIN and PATH may be single-quoted. Commands that merely mention scainer
// (wrapper scripts, pipelines) do not match, so they are left alone.
var scainerHook = regexp.MustCompile(`^(?:'(?:[^']|'\\'')*'|[^\s';&|]+) hook claude -policy (?:'(?:[^']|'\\'')*'|[^\s';&|]+)$`)

// MergeSettings adds the generated settings to an existing settings file and
// returns the new contents. Everything already in the file is kept:
//
//   - deny rules are appended, skipping ones already present;
//   - an env variable that is already set keeps its value;
//   - hooks are appended, and a scainer hook written by an earlier run (with a
//     different binary or policy path) is updated in place.
//
// It returns existing unchanged when there is nothing to add, and an error,
// rather than a guess, when the file does not have the expected shape.
func MergeSettings(existing []byte, gen Settings) ([]byte, error) {
	root := object{}
	if len(bytes.TrimSpace(existing)) > 0 {
		if err := decode(existing, &root); err != nil {
			return nil, err
		}
	}
	changed := false

	if len(gen.Env) > 0 {
		env, err := root.child("env")
		if err != nil {
			return nil, err
		}
		added := false
		for k, v := range gen.Env {
			if _, ok := env[k]; ok {
				continue
			}
			if err := env.set(k, v); err != nil {
				return nil, err
			}
			added = true
		}
		if added {
			if err := root.set("env", env); err != nil {
				return nil, err
			}
			changed = true
		}
	}

	if gen.Permissions != nil {
		perms, err := root.child("permissions")
		if err != nil {
			return nil, err
		}
		var deny []string
		if err := perms.get("deny", &deny); err != nil {
			return nil, err
		}
		before := len(deny)
		for _, rule := range gen.Permissions.Deny {
			if !slices.Contains(deny, rule) {
				deny = append(deny, rule)
			}
		}
		if len(deny) > before {
			if err := perms.set("deny", deny); err != nil {
				return nil, err
			}
			if err := root.set("permissions", perms); err != nil {
				return nil, err
			}
			changed = true
		}
	}

	hooks, err := root.child("hooks")
	if err != nil {
		return nil, err
	}
	hooksChanged := false
	for event, want := range gen.Hooks {
		var groups []object
		if err := hooks.get(event, &groups); err != nil {
			return nil, err
		}
		groups, eventChanged, err := mergeHooks(groups, want)
		if err != nil {
			return nil, fmt.Errorf("hooks.%s: %w", event, err)
		}
		if eventChanged {
			if err := hooks.set(event, groups); err != nil {
				return nil, err
			}
			hooksChanged = true
		}
	}
	if hooksChanged {
		if err := root.set("hooks", hooks); err != nil {
			return nil, err
		}
		changed = true
	}

	if !changed {
		return existing, nil
	}
	return encode(root, "  ")
}

// mergeHooks makes sure every hook command in want runs for all matches of an
// event, without touching hooks that are not scainer's.
func mergeHooks(groups []object, want []Hook) ([]object, bool, error) {
	changed := false
	for _, w := range want {
		for _, wantCmd := range w.Hooks {
			covered := false
			for _, g := range groups {
				var matcher string
				if err := g.get("matcher", &matcher); err != nil {
					return nil, false, err
				}
				var cmds []object
				if err := g.get("hooks", &cmds); err != nil {
					return nil, false, err
				}
				groupChanged := false
				for _, c := range cmds {
					var kind, command string
					if err := c.get("type", &kind); err != nil {
						return nil, false, err
					}
					if kind != "command" {
						continue
					}
					if err := c.get("command", &command); err != nil {
						return nil, false, err
					}
					if command != wantCmd.Command {
						if !scainerHook.MatchString(command) {
							continue
						}
						if err := c.set("command", wantCmd.Command); err != nil {
							return nil, false, err
						}
						groupChanged = true
					}
					// A hook narrowed to some calls, or run in the background
					// where it cannot block, does not count as coverage: the
					// catch-all entry is still added below.
					_, conditional := c["if"]
					_, async := c["async"]
					if (matcher == "" || matcher == "*") && !conditional && !async {
						covered = true
					}
				}
				if groupChanged {
					if err := g.set("hooks", cmds); err != nil {
						return nil, false, err
					}
					changed = true
				}
			}
			if covered {
				continue
			}
			g := object{}
			if w.Matcher != "" {
				if err := g.set("matcher", w.Matcher); err != nil {
					return nil, false, err
				}
			}
			if err := g.set("hooks", []HookCommand{wantCmd}); err != nil {
				return nil, false, err
			}
			groups = append(groups, g)
			changed = true
		}
	}
	return groups, changed, nil
}

// object is a JSON object whose values stay raw, so that keys and values this
// package knows nothing about survive a round trip.
type object map[string]json.RawMessage

// get decodes key into v. A missing or null key leaves v at its zero value.
func (o object) get(key string, v any) error {
	raw, ok := o[key]
	if !ok {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%q: %w", key, err)
	}
	return nil
}

// child returns the object at key, or an empty one if it is missing or null.
func (o object) child(key string) (object, error) {
	c := object{}
	if err := o.get(key, &c); err != nil {
		return nil, err
	}
	if c == nil {
		c = object{}
	}
	return c, nil
}

func (o object) set(key string, v any) error {
	b, err := encode(v, "")
	if err != nil {
		return err
	}
	o[key] = b
	return nil
}

func decode(b []byte, o *object) error {
	if err := json.Unmarshal(b, o); err != nil {
		return fmt.Errorf("not a valid JSON object: %w", err)
	}
	if *o == nil { // literal null
		*o = object{}
	}
	return nil
}

// encode marshals without HTML escaping, so commands containing &, < or >
// stay readable.
func encode(v any, indent string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
