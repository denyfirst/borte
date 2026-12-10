package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// The one script runs on every page. A part that belongs to one page finds
// it by a data attribute anywhere in the document; a dialog finds its own
// parts by attributes inside itself. A name used both ways is found on the
// wrong page: the map on "Who can reach what" was found by [data-reach],
// which the dialogs on Devices and People also hold, so the script stopped
// there and no button on those pages answered.

var lookup = regexp.MustCompile(`(\w+)\.querySelector(?:All)?\("\[(data-[a-z-]+)`)

func TestNoAttributeIsLookedUpBothPageWideAndInsideAPart(t *testing.T) {
	pageWide, inside := map[string]bool{}, map[string]bool{}
	for _, m := range lookup.FindAllSubmatch(Script, -1) {
		if string(m[1]) == "document" {
			pageWide[string(m[2])] = true
		} else {
			inside[string(m[2])] = true
		}
	}
	if len(pageWide) == 0 || len(inside) == 0 {
		t.Fatal("no lookup found: the pattern no longer reads the script")
	}
	for name := range pageWide {
		if inside[name] {
			t.Errorf("[%s] is looked up across the page and inside a part: a page with both finds the wrong one", name)
		}
	}
}

func TestTheMapIsFoundOnlyOnItsPage(t *testing.T) {
	if !strings.Contains(string(Script), `document.querySelector("[data-reach-map]")`) {
		t.Fatal("the script no longer finds the map by [data-reach-map]")
	}
	pages, err := fs.Glob(Templates, "templates/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatal(pages, err)
	}
	for _, p := range pages {
		b, err := fs.ReadFile(Templates, p)
		if err != nil {
			t.Fatal(err)
		}
		n := strings.Count(string(b), "data-reach-map")
		if want := map[bool]int{true: 1, false: 0}[p == "templates/reach.html"]; n != want {
			t.Errorf("%s holds data-reach-map %d times, want %d", p, n, want)
		}
	}
}
