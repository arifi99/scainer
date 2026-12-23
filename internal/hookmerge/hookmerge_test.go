package hookmerge

import "testing"

func TestOwnCommand(t *testing.T) {
	own := OwnCommand("claude")
	for cmd, want := range map[string]bool{
		"scainer hook claude -policy /p/policy.yaml":                    true,
		"scainer hook claude -policy /p/policy.yaml || exit 2":          true,
		`'/a b/it'\''s' hook claude -policy '/p q/policy.yaml'`:         true,
		"scainer hook cursor -policy /p/policy.yaml":                    false,
		"scainer hook claude -policy /p/policy.yaml || true":            false,
		"scainer hook claude -policy /p/policy.yaml || exit 2; ./my.sh": false,
		"./my.sh && scainer hook claude -policy /p/policy.yaml":         false,
		"/home/me/scainer/notify.sh":                                    false,
	} {
		if got := own.MatchString(cmd); got != want {
			t.Errorf("%q: got %v, want %v", cmd, got, want)
		}
	}
}
