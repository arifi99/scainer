// Package pathmatch matches file paths against gitignore-style glob patterns.
//
// Rules:
//   - "*" matches within one path segment, "**" matches across segments.
//   - A pattern without "/" (".env", "*.pem") matches the basename at any depth.
//   - A pattern with "/" ("secrets/**") is anchored at the workspace root.
//   - "**/" at the start matches at any depth, including the root.
//   - A trailing "/" means "everything below".
//   - Patterns starting with "/" or "~/" are absolute.
package pathmatch

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

type Matcher struct {
	rel []*regexp.Regexp
	abs []*regexp.Regexp
}

// Compile builds a Matcher. Empty patterns are skipped.
func Compile(patterns []string) (*Matcher, error) {
	m := &Matcher{}
	for _, pat := range patterns {
		p := filepath.ToSlash(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				p = filepath.ToSlash(home) + p[1:]
			}
		}
		isAbs := strings.HasPrefix(p, "/")
		p = strings.TrimPrefix(p, "./")
		if strings.HasSuffix(p, "/") {
			p += "**"
		}
		body := globToRegex(p)
		var expr string
		switch {
		case isAbs:
			expr = "^" + body + "$"
		case !strings.Contains(p, "/"):
			expr = "(?:^|/)" + body + "$"
		default:
			expr = "^" + body + "$"
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, err
		}
		if isAbs {
			m.abs = append(m.abs, re)
		} else {
			m.rel = append(m.rel, re)
		}
	}
	return m, nil
}

func globToRegex(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); {
		switch {
		case strings.HasPrefix(p[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 3
		case strings.HasPrefix(p[i:], "**"):
			b.WriteString(".*")
			i += 2
		case p[i] == '*':
			b.WriteString("[^/]*")
			i++
		case p[i] == '?':
			b.WriteString("[^/]")
			i++
		default:
			r, size := utf8.DecodeRuneInString(p[i:])
			b.WriteString(regexp.QuoteMeta(string(r)))
			i += size
		}
	}
	return b.String()
}

// Match reports whether path matches any pattern. roots are workspace roots
// used to compute the project-relative path. It errs toward matching: relative
// patterns are also tried against the full path, so ".env" matches
// "/any/where/.env".
func (m *Matcher) Match(path string, roots []string) bool {
	if m == nil {
		return false
	}
	path = filepath.ToSlash(path)

	candidates := []string{strings.TrimPrefix(path, "/"), strings.TrimPrefix(path, "./")}
	for _, root := range roots {
		root = strings.TrimRight(filepath.ToSlash(root), "/")
		if root != "" && strings.HasPrefix(path, root+"/") {
			candidates = append(candidates, path[len(root)+1:])
		}
	}
	for _, c := range candidates {
		for _, re := range m.rel {
			if re.MatchString(c) {
				return true
			}
		}
	}
	if strings.HasPrefix(path, "/") {
		for _, re := range m.abs {
			if re.MatchString(path) {
				return true
			}
		}
	}
	return false
}
