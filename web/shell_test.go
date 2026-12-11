package web

import (
	"regexp"
	"strings"
	"testing"
)

// rule is the body of the one rule whose selector is sel, at the sheet's
// top level.
func rule(t *testing.T, sel string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(sel)+` \{([^}]*)\}`).FindAllStringSubmatch(string(Style), -1)
	if len(m) != 1 {
		t.Fatalf("borte.css has %d rules for %s", len(m), sel)
	}
	return m[0][1]
}

// A face's initials sit in the middle of its circle by their capitals: the
// line is cut to the capitals' height and the space above takes half of
// what is left. A line box with room for letters below the line sat them a
// pixel high (the owner, 11 December 2026). A face with a border takes the
// border off the space above.
func TestAFaceCentresItsInitialsByTheirCapitals(t *testing.T) {
	face := rule(t, ".face")
	for _, want := range []string{
		"--face: 36px;",
		"width: var(--face); height: var(--face);",
		"padding-top: calc((var(--face) - 1cap) / 2);",
		"line-height: 1cap;",
		"text-box: trim-both cap alphabetic;",
		"text-align: center;",
		"white-space: nowrap;",
	} {
		if !strings.Contains(face, want) {
			t.Errorf(".face lacks %q:\n%s", want, face)
		}
	}
	if strings.Contains(face, "inline-grid") || strings.Contains(face, "place-items") {
		t.Errorf(".face still centres by the line box:\n%s", face)
	}
	if small := rule(t, ".face.small"); !strings.Contains(small, "--face: 28px;") || strings.Contains(small, "height") {
		t.Errorf(".face.small sizes itself apart from --face: %s", small)
	}
	unknown := rule(t, ".face.unknown")
	if !strings.Contains(unknown, "border: 1.5px dashed") || !strings.Contains(unknown, "padding-top: calc((var(--face) - 1cap) / 2 - 1.5px);") {
		t.Errorf(".face.unknown does not take its border off the space above: %s", unknown)
	}
}

// The menu folds only where the whole menu fits beside the page; a narrower
// screen keeps the icons, and a phone opens the menu from its top bar. The
// fold moves the page with it, and not at all for a reader who asks for
// less motion.
func TestTheMenuFoldsOnlyWhereTheWholeMenuFits(t *testing.T) {
	css := string(Style)
	for _, want := range []string{
		"@property --rail { syntax: \"<length>\"; inherits: true; initial-value: 248px; }",
		":root { transition: --rail 0.3s cubic-bezier(0.2, 0, 0, 1); }",
		".shell { display: grid; grid-template-columns: var(--rail) minmax(0, 1fr); min-height: 100vh; }",
		"@media (min-width: 961px) {\n  :root[data-rail=\"folded\"] { --rail: 72px; }\n}",
		"@media (max-width: 960px) {\n  .rail-fold { display: none; }\n}",
		"@media (min-width: 761px) and (max-width: 960px) {\n  :root { --rail: 72px; }",
		"@container rail (max-width: 60px) {",
		"@media (prefers-reduced-motion: reduce) {\n  *, *::before, *::after { animation: none !important; transition: none !important; }",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("borte.css lacks %q", want)
		}
	}
	if !strings.Contains(rule(t, ".rail"), "container: rail / inline-size;") {
		t.Error("the rail does not answer its own width")
	}
	// Every rule that folds the menu waits for a screen with room for it.
	for _, m := range regexp.MustCompile(`(?m)^(\s*):root\[data-rail="folded"\][^{]*\{`).FindAllStringSubmatchIndex(css, -1) {
		line := css[m[0]:m[1]]
		if strings.Contains(line, ".rail-fold .icon") {
			continue // the chevron's turn, drawn only where the fold is
		}
		open := strings.LastIndex(css[:m[0]], "@media (min-width: 961px) {")
		if open < 0 || strings.Contains(css[open:m[0]], "\n}") || m[3] == m[2] {
			t.Errorf("%q folds the menu on any screen", strings.TrimSpace(line))
		}
	}
}
