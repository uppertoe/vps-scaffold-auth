package server

import "testing"

func TestWithArticle(t *testing.T) {
	for domain, want := range map[string]string{
		"rdh.org.example":     "an rdh.org.example",
		"mdri.edu.example":    "an mdri.edu.example",
		"metrohealth.example": "a metrohealth.example",
		"health.gov.example":  "a health.gov.example",
		"alder.org.example":   "an alder.org.example",
		"slh.org.example":     "an slh.org.example",
		"unicity.edu.example": "a unicity.edu.example",
		"pinehill.example":    "a pinehill.example",
		"ux.edu.example":      "a ux.edu.example",
	} {
		if got := withArticle(domain); got != want {
			t.Errorf("withArticle(%q) = %q, want %q", domain, got, want)
		}
	}
}
