package web

import (
	"flag"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write place.css anew from borte.css")

const placeHead = "/* Borte's pages' rules that place.html uses, written by go test ./web -run TestPlaceStyle -update */\n"

// borte-proxy's page carries its style sheet inside it, at every path of
// every place it does not open, so it carries only the rules it uses. They
// are the pages' own, word for word: a change in borte.css that place.css
// does not follow fails here.
func TestPlaceStyleIsThePagesOwnRules(t *testing.T) {
	want := placeHead + placeRules(t)
	if *update {
		if err := os.WriteFile("place.css", []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if PlaceStyle != want {
		t.Fatal("place.css is not what borte.css gives; write it anew with: go test ./web -run TestPlaceStyle -update")
	}
	// The one thing it names from elsewhere is the font, which borte-proxy
	// puts inside it.
	if n := strings.Count(want, "url("); n != 1 || !strings.Contains(want, `url("schibsted-grotesk.woff2")`) {
		t.Errorf("place.css names %d files, want the font alone", n)
	}
	for _, must := range []string{"@font-face", "prefers-color-scheme:dark", ".passage.locked .tunnel-lock", ".kind.places.stalled", ".kind.places.stopped", ".btn.secondary"} {
		if !strings.Contains(want, must) {
			t.Errorf("place.css lacks %s", must)
		}
	}
	for _, never := range []string{".dialog", ".rail", "[data-", "--face-1", "@keyframes"} {
		if strings.Contains(strings.ReplaceAll(want, `:root:not([data-theme="light"])`, ""), never) {
			t.Errorf("place.css carries %s, which its page does not use", never)
		}
	}
}

// Place names only icons Icons has, and neither it nor its style sheet can
// run, fetch or frame anything.
func TestPlaceFetchesAndRunsNothing(t *testing.T) {
	for _, m := range regexp.MustCompile(`icon "(i-[a-z]+)"`).FindAllStringSubmatch(Place, -1) {
		if !strings.Contains(string(Icons), `<symbol id="`+m[1]+`" `) {
			t.Errorf("no icon %s", m[1])
		}
	}
	for _, banned := range []string{"<script", " src=", "<img", "<iframe", "<form", "<use", " style=", "http-equiv", "@import"} {
		if strings.Contains(Place+PlaceStyle, banned) {
			t.Errorf("the page carries %s", banned)
		}
	}
	if regexp.MustCompile(`\son[a-z]+\s*=`).MatchString(Place) {
		t.Error("the page carries an event handler")
	}
	// Its links go to the pages' own name, or are the address it is at.
	for _, m := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(Place, -1) {
		if !slices.Contains([]string{"https://{{.Gate}}/", "", "{{tab}}"}, m[1]) {
			t.Errorf("the page links %q", m[1])
		}
	}
}

var (
	cssComment  = regexp.MustCompile(`(?s)/\*.*?\*/`)
	cssSpace    = regexp.MustCompile(`\s+`)
	cssNot      = regexp.MustCompile(`:not\([^()]*\)`)
	cssClass    = regexp.MustCompile(`\.([a-z][a-z0-9-]*)`)
	cssElement  = regexp.MustCompile(`(?:^|[\s>+~])([a-z][a-z0-9]*)`)
	cssProperty = regexp.MustCompile(`^(--[a-z0-9-]+):`)
	cssVar      = regexp.MustCompile(`var\((--[a-z0-9-]+)`)
	htmlClass   = regexp.MustCompile(`class="([^"]*)"`)
	htmlElement = regexp.MustCompile(`<([a-z][a-z0-9]*)`)
)

// placeRules is borte.css without what place.html cannot meet: selectors of
// a class, an element or an attribute it has not, and custom properties no
// rule left reads.
func placeRules(t *testing.T) string {
	t.Helper()
	have := map[string]bool{"*": true, "svg": true, ".icon": true, ".small": true}
	for _, m := range htmlClass.FindAllStringSubmatch(Place, -1) {
		for _, c := range strings.Fields(m[1]) {
			have["."+c] = true
		}
	}
	for _, m := range htmlElement.FindAllStringSubmatch(Place, -1) {
		have[m[1]] = true
	}
	css := cssComment.ReplaceAllString(string(Style), "")
	kept := keepRules(t, css, have)
	for {
		read := map[string]bool{}
		for _, m := range cssVar.FindAllStringSubmatch(kept, -1) {
			read[m[1]] = true
		}
		next := regexp.MustCompile(`--[a-z0-9-]+:[^;{}]*;`).ReplaceAllStringFunc(kept, func(d string) string {
			if read[cssProperty.FindStringSubmatch(d)[1]] {
				return d
			}
			return ""
		})
		if next == kept {
			return kept
		}
		kept = next
	}
}

// keepRules returns the rules of css, one to a line, whose selectors a page
// with have can meet.
func keepRules(t *testing.T, css string, have map[string]bool) string {
	t.Helper()
	var out strings.Builder
	for css = strings.TrimSpace(css); css != ""; css = strings.TrimSpace(css) {
		open := strings.IndexByte(css, '{')
		if open < 0 {
			t.Fatalf("borte.css: a rule without a block: %.60q", css)
		}
		head, depth, end := strings.TrimSpace(css[:open]), 0, -1
		for i := open; i < len(css); i++ {
			if css[i] == '{' {
				depth++
			} else if css[i] == '}' {
				if depth--; depth == 0 {
					end = i
					break
				}
			}
		}
		if end < 0 {
			t.Fatalf("borte.css: a block that does not end: %.60q", css)
		}
		body := css[open+1 : end]
		css = css[end+1:]
		switch {
		case strings.HasPrefix(head, "@media"):
			if inner := keepRules(t, body, have); inner != "" {
				out.WriteString(tight(head) + "{\n" + inner + "}\n")
			}
		case head == "@font-face":
			out.WriteString(head + "{" + tight(body) + "}\n")
		case strings.HasPrefix(head, "@"): // animations, containers, registered properties: the page has none
		default:
			var sel []string
			for s := range strings.SplitSeq(tight(head), ",") {
				if meets(s, have) {
					sel = append(sel, s)
				}
			}
			if sel != nil {
				out.WriteString(strings.Join(sel, ",") + "{" + tight(body) + "}\n")
			}
		}
	}
	return out.String()
}

// meets reports whether a page with have may hold what selector s names. A
// :not() refuses nothing here: at worst a rule stays that never applies.
func meets(s string, have map[string]bool) bool {
	s = cssNot.ReplaceAllString(s, "")
	if strings.ContainsAny(s, "[(") || strings.Contains(s, ":disabled") {
		return false
	}
	for _, m := range cssClass.FindAllStringSubmatch(s, -1) {
		if !have["."+m[1]] {
			return false
		}
	}
	for _, m := range cssElement.FindAllStringSubmatch(s, -1) {
		if !have[m[1]] {
			return false
		}
	}
	return true
}

// tight takes the space out of CSS that a browser does not need, leaving
// one where values and selectors need it.
func tight(s string) string {
	s = strings.TrimSpace(cssSpace.ReplaceAllString(s, " "))
	for _, c := range []string{", ", ": ", "; "} {
		s = strings.ReplaceAll(s, c, c[:1])
	}
	return s
}
