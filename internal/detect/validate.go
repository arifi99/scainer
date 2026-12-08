package detect

import (
	"math"
	"regexp"
	"strings"
)

// ShannonEntropy returns the Shannon entropy (in bits per byte) of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	var entropy float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// ValidLuhn reports whether s (after stripping spaces and hyphens) is a
// 13-to-19 digit number passing the Luhn mod-10 checksum.
func ValidLuhn(s string) bool {
	digits := make([]int, 0, len(s))
	allSame := true
	first := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if first == -1 {
			first = d
		} else if d != first {
			allSame = false
		}
		digits = append(digits, d)
	}
	if len(digits) < 13 || len(digits) > 19 || allSame {
		return false
	}
	sum := 0
	dbl := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if dbl {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		dbl = !dbl
	}
	return sum%10 == 0
}

// ValidIBAN reports whether s (after stripping spaces and hyphens) passes the
// ISO 13616 Mod-97 checksum.
func ValidIBAN(s string) bool {
	var clean []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c = c - 'a' + 'A'
		}
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
		clean = append(clean, c)
	}
	if len(clean) < 15 || len(clean) > 34 {
		return false
	}
	if clean[0] < 'A' || clean[0] > 'Z' || clean[1] < 'A' || clean[1] > 'Z' ||
		clean[2] < '0' || clean[2] > '9' || clean[3] < '0' || clean[3] > '9' {
		return false
	}
	rearranged := append(clean[4:], clean[:4]...)
	rem := 0
	for _, c := range rearranged {
		if c >= '0' && c <= '9' {
			rem = (rem*10 + int(c-'0')) % 97
		} else {
			v := int(c-'A') + 10
			rem = (rem*10 + v/10) % 97
			rem = (rem*10 + v%10) % 97
		}
	}
	return rem == 1
}

// ValidSSN reports whether s is a structurally valid 9-digit US SSN (rejecting
// invalid SSA area, group, and serial numbers).
func ValidSSN(s string) bool {
	var digits [9]byte
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == ' ' {
			continue
		}
		if c < '0' || c > '9' || n >= 9 {
			return false
		}
		digits[n] = c - '0'
		n++
	}
	if n != 9 {
		return false
	}
	area := int(digits[0])*100 + int(digits[1])*10 + int(digits[2])
	group := int(digits[3])*10 + int(digits[4])
	serial := int(digits[5])*1000 + int(digits[6])*100 + int(digits[7])*10 + int(digits[8])
	if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
		return false
	}
	return true
}

var defaultStopwords = []string{
	"example",
	"dummy",
	"changeme",
	"placeholder",
	"your_api_key",
	"your-api-key",
	"test_key",
	"fake_key",
	"xxxxxxx",
	"00000000",
	"12345678",
}

// HasStopword reports whether s contains any stopword (case-insensitive).
func HasStopword(s string, stopwords []string) bool {
	if len(stopwords) == 0 {
		return false
	}
	lower := strings.ToLower(s)
	for _, sw := range stopwords {
		if sw != "" && strings.Contains(lower, strings.ToLower(sw)) {
			return true
		}
	}
	return false
}

// ValidatedRegexConfig configures a ValidatedRegex detector.
type ValidatedRegexConfig struct {
	ID              string
	Pattern         string
	SecretGroup     int
	MinEntropy      float64
	Keywords        []string
	FilterStopwords bool
	Validator       func(string) bool
}

// ValidatedRegex is a Detector that combines RE2 regex matching with optional
// keyword prefiltering, capture-group extraction, Shannon entropy, stopword
// filtering, and custom checksum validators.
type ValidatedRegex struct {
	id              string
	re              *regexp.Regexp
	secretGroup     int
	minEntropy      float64
	keywords        []string
	filterStopwords bool
	validator       func(string) bool
}

func NewValidatedRegex(cfg ValidatedRegexConfig) (*ValidatedRegex, error) {
	re, err := regexp.Compile(cfg.Pattern)
	if err != nil {
		return nil, err
	}
	kw := make([]string, 0, len(cfg.Keywords))
	for _, k := range cfg.Keywords {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			kw = append(kw, k)
		}
	}
	return &ValidatedRegex{
		id:              cfg.ID,
		re:              re,
		secretGroup:     cfg.SecretGroup,
		minEntropy:      cfg.MinEntropy,
		keywords:        kw,
		filterStopwords: cfg.FilterStopwords,
		validator:       cfg.Validator,
	}, nil
}

func (v *ValidatedRegex) ID() string { return v.id }

func (v *ValidatedRegex) Detect(text string) []Finding {
	if len(v.keywords) > 0 {
		lower := strings.ToLower(text)
		found := false
		for _, k := range v.keywords {
			if strings.Contains(lower, k) {
				found = true
				break
			}
		}
		if !found {
			return nil
		}
	}

	matches := v.re.FindAllStringSubmatchIndex(text, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make([]Finding, 0, len(matches))
	grp := v.secretGroup
	for _, m := range matches {
		idx := grp * 2
		if idx+1 >= len(m) || m[idx] < 0 || m[idx+1] < 0 {
			continue
		}
		start, end := m[idx], m[idx+1]
		val := text[start:end]
		if v.minEntropy > 0 && ShannonEntropy(val) < v.minEntropy {
			continue
		}
		if v.filterStopwords && HasStopword(val, defaultStopwords) {
			continue
		}
		if v.validator != nil && !v.validator(val) {
			continue
		}
		out = append(out, Finding{RuleID: v.id, Start: start, End: end})
	}
	return out
}
