package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestSpecV1ContainsAllHeadings checks that the frozen v1 specification carries
// every section heading of DESIGN v4 and the addendum's A1-A8.
func TestSpecV1ContainsAllHeadings(t *testing.T) {
	specBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "SPEC-v1.md"))
	if err != nil {
		t.Fatal(err)
	}
	designBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "DESIGN.md"))
	if err != nil {
		t.Fatal(err)
	}
	m3Bytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "DESIGN-M3.md"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(specBytes)
	design := string(designBytes)
	m3 := string(m3Bytes)

	topRe := regexp.MustCompile(`(?m)^\d+\.\s+\S.*$`)
	tops := topRe.FindAllString(design, -1)
	if len(tops) < 13 {
		t.Fatalf("extracted only %d DESIGN section headings", len(tops))
	}
	for _, h := range tops {
		if !strings.Contains(spec, h) {
			t.Errorf("SPEC-v1.md is missing DESIGN heading %q", h)
		}
	}
	// Subsection titles such as "2.1 Types" and "6.5 Checks".
	subRe := regexp.MustCompile(`(?m)^(\d+\.\d+\s+[A-Za-z-]+)[.]`)
	for _, m := range subRe.FindAllStringSubmatch(design, -1) {
		if !strings.Contains(spec, m[1]) {
			t.Errorf("SPEC-v1.md is missing DESIGN subsection %q", m[1])
		}
	}
	aRe := regexp.MustCompile(`(?m)^A[1-8]\.\s+\S.*$`)
	as := aRe.FindAllString(m3, -1)
	if len(as) != 8 {
		t.Fatalf("extracted %d addendum A headings, want 8", len(as))
	}
	for _, h := range as {
		if !strings.Contains(spec, h) {
			t.Errorf("SPEC-v1.md is missing addendum heading %q", h)
		}
	}
	// The addendum's rules must be folded in, not appended: no unmodified
	// copy of the addendum title should appear.
	if strings.Contains(spec, "DESIGN ADDENDUM M3: ROSTER EVIDENCE") {
		t.Error("SPEC-v1.md still carries the addendum title")
	}
	if !strings.Contains(spec, "v1.0.0") {
		t.Error("SPEC-v1.md is not marked v1.0.0")
	}
}
