package detect

import "strings"

// BuiltinPII returns opt-in local PII detectors (Luhn-validated payment cards,
// SSA-validated US SSNs, Mod-97 IBANs, non-example emails, and phone numbers).
func BuiltinPII() []Detector {
	configs := []ValidatedRegexConfig{
		{
			ID:        "builtin/pii-credit-card",
			Pattern:   `\b(?:\d[ -]*?){13,19}\b`,
			Validator: ValidLuhn,
		},
		{
			ID:        "builtin/pii-ssn",
			Pattern:   `\b\d{3}-\d{2}-\d{4}\b`,
			Validator: ValidSSN,
		},
		{
			ID:        "builtin/pii-iban",
			Pattern:   `\b[A-Z]{2}\d{2}[A-Z0-9 ]{11,30}\b`,
			Validator: ValidIBAN,
		},
		{
			ID:      "builtin/pii-email",
			Pattern: `\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`,
			Validator: func(s string) bool {
				lower := strings.ToLower(s)
				for _, dom := range []string{"@example.com", "@example.org", "@example.net", "@test.local", "@localhost"} {
					if strings.HasSuffix(lower, dom) {
						return false
					}
				}
				return true
			},
		},
		{
			ID:      "builtin/pii-phone",
			Pattern: `(?:\+[1-9]\d{0,2}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b`,
		},
	}

	out := make([]Detector, 0, len(configs))
	for _, cfg := range configs {
		d, err := NewValidatedRegex(cfg)
		if err != nil {
			panic("detect: bad builtin PII pattern " + cfg.ID + ": " + err.Error())
		}
		out = append(out, d)
	}
	return out
}
