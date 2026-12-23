package claudecode

import (
	"fmt"
	"slices"

	"scainer/internal/hookmerge"
)

var ownCommand = hookmerge.OwnCommand("claude")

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
	root, err := hookmerge.Parse(existing)
	if err != nil {
		return nil, err
	}
	changed := false

	if len(gen.Env) > 0 {
		env, err := root.Child("env")
		if err != nil {
			return nil, err
		}
		added := false
		for k, v := range gen.Env {
			if _, ok := env[k]; ok {
				continue
			}
			if err := env.Set(k, v); err != nil {
				return nil, err
			}
			added = true
		}
		if added {
			if err := root.Set("env", env); err != nil {
				return nil, err
			}
			changed = true
		}
	}

	if gen.Permissions != nil {
		perms, err := root.Child("permissions")
		if err != nil {
			return nil, err
		}
		var deny []string
		if err := perms.Get("deny", &deny); err != nil {
			return nil, err
		}
		before := len(deny)
		for _, rule := range gen.Permissions.Deny {
			if !slices.Contains(deny, rule) {
				deny = append(deny, rule)
			}
		}
		if len(deny) > before {
			if err := perms.Set("deny", deny); err != nil {
				return nil, err
			}
			if err := root.Set("permissions", perms); err != nil {
				return nil, err
			}
			changed = true
		}
	}

	hooks, err := root.Child("hooks")
	if err != nil {
		return nil, err
	}
	hooksChanged := false
	for event, want := range gen.Hooks {
		var groups []hookmerge.Object
		if err := hooks.Get(event, &groups); err != nil {
			return nil, err
		}
		groups, eventChanged, err := mergeHooks(groups, want)
		if err != nil {
			return nil, fmt.Errorf("hooks.%s: %w", event, err)
		}
		if eventChanged {
			if err := hooks.Set(event, groups); err != nil {
				return nil, err
			}
			hooksChanged = true
		}
	}
	if hooksChanged {
		if err := root.Set("hooks", hooks); err != nil {
			return nil, err
		}
		changed = true
	}

	if !changed {
		return existing, nil
	}
	return hookmerge.Encode(root, "  ")
}

// mergeHooks makes sure every hook command in want runs for all matches of an
// event, without touching hooks that are not scainer's.
func mergeHooks(groups []hookmerge.Object, want []Hook) ([]hookmerge.Object, bool, error) {
	changed := false
	for _, w := range want {
		for _, wantCmd := range w.Hooks {
			covered := false
			for _, g := range groups {
				var matcher string
				if err := g.Get("matcher", &matcher); err != nil {
					return nil, false, err
				}
				var cmds []hookmerge.Object
				if err := g.Get("hooks", &cmds); err != nil {
					return nil, false, err
				}
				groupChanged := false
				for _, c := range cmds {
					var kind, command string
					if err := c.Get("type", &kind); err != nil {
						return nil, false, err
					}
					if kind != "command" {
						continue
					}
					if err := c.Get("command", &command); err != nil {
						return nil, false, err
					}
					if command != wantCmd.Command {
						if !ownCommand.MatchString(command) {
							continue
						}
						if err := c.Set("command", wantCmd.Command); err != nil {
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
					if err := g.Set("hooks", cmds); err != nil {
						return nil, false, err
					}
					changed = true
				}
			}
			if covered {
				continue
			}
			g := hookmerge.Object{}
			if w.Matcher != "" {
				if err := g.Set("matcher", w.Matcher); err != nil {
					return nil, false, err
				}
			}
			if err := g.Set("hooks", []HookCommand{wantCmd}); err != nil {
				return nil, false, err
			}
			groups = append(groups, g)
			changed = true
		}
	}
	return groups, changed, nil
}
