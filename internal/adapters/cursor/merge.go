package cursor

import (
	"fmt"

	"scainer/internal/hookmerge"
)

var ownCommand = hookmerge.OwnCommand("cursor")

// MergeHooks adds the generated hooks to an existing hooks.json and returns
// the new contents. Other hooks and unknown fields are kept: Cursor runs every
// hook on an event and any deny wins, so they cannot weaken scainer's.
//
// A scainer hook written by an earlier run is brought up to date in place,
// including failClosed. MergeHooks returns existing unchanged when there is
// nothing to do, and an error, rather than a guess, when the file does not
// have the expected shape.
func MergeHooks(existing []byte, gen HooksFile) ([]byte, error) {
	root, err := hookmerge.Parse(existing)
	if err != nil {
		return nil, err
	}
	changed := false

	var version int
	if err := root.Get("version", &version); err != nil {
		return nil, err
	}
	switch version {
	case gen.Version:
	case 0: // missing
		if err := root.Set("version", gen.Version); err != nil {
			return nil, err
		}
		changed = true
	default:
		return nil, fmt.Errorf("unsupported hooks.json version %d (want %d)", version, gen.Version)
	}

	hooks, err := root.Child("hooks")
	if err != nil {
		return nil, err
	}
	for event, want := range gen.Hooks {
		var defs []hookmerge.Object
		if err := hooks.Get(event, &defs); err != nil {
			return nil, err
		}
		eventChanged := false
		for _, w := range want {
			covered, updated, err := updateOwn(defs, w)
			if err != nil {
				return nil, fmt.Errorf("hooks.%s: %w", event, err)
			}
			eventChanged = eventChanged || updated
			if covered {
				continue
			}
			def := hookmerge.Object{}
			if err := def.Set("command", w.Command); err != nil {
				return nil, err
			}
			if err := def.Set("failClosed", w.FailClosed); err != nil {
				return nil, err
			}
			if w.Matcher != "" {
				if err := def.Set("matcher", w.Matcher); err != nil {
					return nil, err
				}
			}
			defs = append(defs, def)
			eventChanged = true
		}
		if eventChanged {
			if err := hooks.Set(event, defs); err != nil {
				return nil, err
			}
			changed = true
		}
	}
	if !changed {
		return existing, nil
	}
	if err := root.Set("hooks", hooks); err != nil {
		return nil, err
	}
	return hookmerge.Encode(root, "  ")
}

// updateOwn brings scainer's own hooks in defs in line with want. covered
// reports whether one of them already runs for everything want matches.
func updateOwn(defs []hookmerge.Object, want HookDef) (covered, changed bool, err error) {
	for _, d := range defs {
		var command, matcher string
		var failClosed bool
		if err := d.Get("command", &command); err != nil {
			return false, false, err
		}
		if command != want.Command && !ownCommand.MatchString(command) {
			continue
		}
		if err := d.Get("matcher", &matcher); err != nil {
			return false, false, err
		}
		if err := d.Get("failClosed", &failClosed); err != nil {
			return false, false, err
		}
		if command != want.Command {
			if err := d.Set("command", want.Command); err != nil {
				return false, false, err
			}
			changed = true
		}
		if failClosed != want.FailClosed {
			if err := d.Set("failClosed", want.FailClosed); err != nil {
				return false, false, err
			}
			changed = true
		}
		if matcher == "" || matcher == "*" || matcher == want.Matcher {
			covered = true
		}
	}
	return covered, changed, nil
}
