package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/factor"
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

// borted writes a setup code as two groups of five with a space between
// them, and the From afar dialog shows each group in a part of its own.
// Split anywhere else, the whole code lands in the first part and breaks
// onto two lines; the owner's phone test of 14 December 2026 saw that.
func TestTheSetupCodeIsSplitWhereBortedSplitsIt(t *testing.T) {
	s, err := factor.NewSetup()
	if err != nil {
		t.Fatal(err)
	}
	groups := strings.Split(string(s), " ")
	if len(groups) != 2 || len(groups[0]) != factor.SetupLength/2 || len(groups[1]) != factor.SetupLength/2 {
		t.Fatalf("a setup code is no longer two groups split by a space: %d groups", len(groups))
	}
	if n := strings.Count(string(Script), `r.setup.split(" ")`); n != 1 {
		t.Fatalf("the script splits the setup code by a space %d times, want once", n)
	}
	if strings.Contains(string(Script), `r.setup.split("-")`) {
		t.Fatal("the script splits the setup code by a dash, which borted never writes")
	}
}
