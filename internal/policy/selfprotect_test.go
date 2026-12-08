package policy

import "testing"

func TestSelfProtectionDefaultsAndValidation(t *testing.T) {
	p, err := Parse([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p.SelfProtection != ActionBlock {
		t.Fatalf("default = %q, want block", p.SelfProtection)
	}
	for _, v := range []string{"off", "log", "warn", "block"} {
		if _, err := Parse([]byte("version: 1\nself_protection: \"" + v + "\"\n")); err != nil {
			t.Errorf("%s should be valid: %v", v, err)
		}
	}
	for _, v := range []string{"redact", "maybe"} {
		if _, err := Parse([]byte("version: 1\nself_protection: " + v + "\n")); err == nil {
			t.Errorf("%s should be rejected", v)
		}
	}
}
