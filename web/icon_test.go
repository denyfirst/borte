package web

import (
	"regexp"
	"strings"
	"testing"
)

// The family's rule for a tab icon: the dark square, the mark's first letter
// and its stop, drawn as shapes and nothing else. A browser renders an SVG
// icon with its full engine, so anything that can run, fetch or style is
// refused, not merely unused.
func TestIconIsTheSquareTheLetterAndTheStop(t *testing.T) {
	svg := string(Icon)
	for _, want := range []string{
		`viewBox="0 0 32 32"`,
		`role="img"`,
		`aria-label="borte"`,
		`<rect width="32" height="32" rx="7" fill="#16181d"/>`,
		`<path fill="#f0f0f2" d="`,
		`<path fill="#8fb0ff" d="`,
	} {
		if !strings.Contains(svg, want) {
			t.Errorf("the icon lacks %s", want)
		}
	}
	if n := strings.Count(svg, "<path"); n != 2 {
		t.Errorf("the icon has %d paths, want the letter and the stop", n)
	}
	for _, banned := range []string{"<script", "href", "<style", "style=", "url(", "<use", "<image", "<foreignObject"} {
		if strings.Contains(svg, banned) {
			t.Errorf("the icon carries %s", banned)
		}
	}
	if regexp.MustCompile(`\son[a-z]+\s*=`).MatchString(svg) {
		t.Error("the icon carries an event handler")
	}
}

// Borte blue is the stop's colour on the dark square. It must stay apart
// from the family's verdict colours, which mean good, weak and insecure, and
// from the organisation's red, which belongs to the denyfirst credit alone.
func TestTheStopIsBorteBlueAndNoVerdictsColour(t *testing.T) {
	stop := regexp.MustCompile(`<path fill="(#[0-9a-f]{6})"`).FindAllStringSubmatch(string(Icon), -1)
	if len(stop) != 2 || stop[1][1] != "#8fb0ff" {
		t.Fatalf("the stop's colour is %v, want #8fb0ff", stop)
	}
	for _, taken := range []string{
		"#1f6a44", "#6fbf92", // strong
		"#845900", "#d9a23c", // weak
		"#b3202e", "#ff7c86", // insecure
		"#c42b3a", "#ed4552", // denyfirst
	} {
		if strings.Contains(string(Icon), taken) {
			t.Errorf("the icon uses %s", taken)
		}
	}
}
