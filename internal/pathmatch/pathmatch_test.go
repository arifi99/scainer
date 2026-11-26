package pathmatch

import "testing"

func TestMatch(t *testing.T) {
	m, err := Compile([]string{".env", ".env.*", "secrets/**", "**/*.pem", "keys/", "/etc/shadow"})
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{"/work/proj"}
	cases := []struct {
		path string
		want bool
	}{
		{"/work/proj/.env", true},
		{"/work/proj/sub/dir/.env", true},
		{"/work/proj/.env.local", true},
		{"/work/proj/environment.ts", false},
		{"/work/proj/secrets/a/b.txt", true},
		{"/work/proj/src/secrets/a.txt", false}, // anchored at root
		{"/work/proj/cert.pem", true},
		{"/work/proj/deep/x/cert.pem", true},
		{"/work/proj/cert.pem.md", false},
		{"/work/proj/keys/id", true},
		{"/etc/shadow", true},
		{"/etc/shadowed", false},
		{"/work/proj/src/main.go", false},
		{"secrets/x", true}, // already relative
		{".env", true},
	}
	for _, c := range cases {
		if got := m.Match(c.path, roots); got != c.want {
			t.Errorf("Match(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestNilAndEmpty(t *testing.T) {
	var nilM *Matcher
	if nilM.Match("/a/.env", nil) {
		t.Fatal("nil matcher must not match")
	}
	m, _ := Compile([]string{"", "  "})
	if m.Match("/a/.env", nil) {
		t.Fatal("empty patterns must not match")
	}
}
