package pages

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// The pages an admin signs in to, each drawn with the menu.
var signedInPages = []string{"/", "/people", "/devices", "/places", "/audit", "/gate"}

// The fold's cookie folds the menu with its one value alone. Anything else,
// however close, is the menu open: another case, another word, a space, a
// cookie without the pages' __Host- name, a value far too long, or markup.
func TestTheFoldCookieTakesOnlyFolded(t *testing.T) {
	for header, want := range map[string]bool{
		"__Host-borte-rail=folded":                       true,
		"__Host-borte-rail=Folded":                       false,
		"__Host-borte-rail=FOLDED":                       false,
		"__Host-borte-rail=open":                         false,
		"__Host-borte-rail=foldedfolded":                 false,
		"__Host-borte-rail=folde":                        false,
		"__Host-borte-rail=folded%20":                    false,
		"__Host-borte-rail=":                             false,
		"__host-borte-rail=folded":                       false,
		"borte-rail=folded":                              false,
		"__Host-borte-theme=folded":                      false,
		"__Host-borte-rail=" + strings.Repeat("f", 4096): false,
		`__Host-borte-rail="><b>folded`:                  false,
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Cookie", header)
		if got := folded(r); got != want {
			t.Errorf("folded(%.60q) = %v", header, got)
		}
	}
	if folded(httptest.NewRequest("GET", "/", nil)) {
		t.Error("no cookie folded the menu")
	}
}

// Every signed-in page draws the menu as its cookie says, before any
// script runs: open by default with a button that folds it, folded with
// one that opens it. A cookie Borte never sets draws the menu open, and
// nothing of it reaches the page.
func TestTheMenuIsDrawnFoldedOrOpenAsItsCookieSays(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	with := func(path, header string) string {
		t.Helper()
		w := l.do(call{method: "GET", path: path, from: leylaAt, cookie: token, edit: func(r *http.Request) {
			if header != "" {
				r.Header.Add("Cookie", header)
			}
		}})
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s with %q: %d", path, header, w.Code)
		}
		return w.Body.String()
	}
	const (
		fold = `<button class="rail-fold" type="button" data-rail-fold aria-expanded="true" aria-label="Fold the menu" title="Fold the menu">`
		open = `<button class="rail-fold" type="button" data-rail-fold aria-expanded="false" aria-label="Open the menu" title="Open the menu">`
	)
	l.enrol(device(9, 0))
	for _, path := range append(slices.Clone(signedInPages), whyPath+"?device="+l.devices()[0].ID) {
		page := with(path, "")
		holds(t, page, `<html lang="en">`, fold)
		if strings.Contains(page, "data-rail=") || strings.Contains(page, open) || strings.Count(page, "data-rail-fold") != 1 {
			t.Fatalf("%s without the cookie:\n%s", path, page)
		}
		page = with(path, RailCookie+"=folded")
		holds(t, page, `<html lang="en" data-rail="folded">`, open)
		if strings.Contains(page, fold) || strings.Count(page, "data-rail-fold") != 1 {
			t.Fatalf("%s folded:\n%s", path, page)
		}
		for _, junk := range []string{RailCookie + "=Folded", RailCookie + `="><b>folded`, "borte-rail=folded"} {
			page = with(path, junk)
			holds(t, page, `<html lang="en">`, fold)
			if strings.Contains(page, "data-rail=") || strings.Contains(page, "<b>folded") {
				t.Fatalf("%s with %q:\n%s", path, junk, page)
			}
		}
	}
	// The theme and the fold are drawn together.
	holds(t, with("/people", ThemeCookie+"=dark; "+RailCookie+"=folded"), `<html lang="en" data-theme="dark" data-rail="folded">`)
}

// The menu's foot is one column: who is signed in, the scheme in three
// even parts, each with its icon and its word, then signing out as the
// menu's last item, named in words. The maker's line has left the menu for
// the foot of every page, after what the page holds, once, with both names
// drawn as their marks.
func TestTheMenusFootIsOneColumnAndThePageEndsWithTheMaker(t *testing.T) {
	l := newLab(t)
	token, _ := l.signIn("Leyla Aliyeva", leylaAt)
	const colophon = `<footer class="colophon">
        <p>by <span class="org"><span class="org-deny">deny</span>first<span class="org-stop">.</span></span></p>
        <p>Collects nothing. What <span class="product">borte<span class="wordmark-stop" aria-hidden="true">.</span></span> knows stays on this gate.</p>
      </footer>
    </main>`
	l.enrol(device(9, 0))
	for _, path := range append(slices.Clone(signedInPages), whyPath+"?device="+l.devices()[0].ID) {
		page := l.page(token, path)
		rail := page[strings.Index(page, `<nav class="rail"`):strings.Index(page, "</nav>")]
		foot := rail[strings.Index(rail, `<div class="rail-foot">`):]
		me, scheme, out := strings.Index(foot, `<div class="me" data-tip="Leyla Aliyeva">`), strings.Index(foot, `<div class="segmented scheme" role="group" aria-label="Theme">`), strings.Index(foot, `<button class="rail-item" type="button" data-sign-out data-tip="Sign out">`)
		if me < 0 || scheme <= me || out <= scheme {
			t.Fatalf("%s: the foot is not who, scheme, sign out (%d %d %d):\n%s", path, me, scheme, out, foot)
		}
		holds(t, foot,
			`data-set-theme="system" data-tip="Auto"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-auto"/></svg><span class="rail-label">Auto</span></button>`,
			`data-set-theme="light" data-tip="Light"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-sun"/></svg><span class="rail-label">Light</span></button>`,
			`data-set-theme="dark" data-tip="Dark"><svg class="icon small" aria-hidden="true"><use href="/assets/icons.svg#i-moon"/></svg><span class="rail-label">Dark</span></button>`,
			`<use href="/assets/icons.svg#i-signout"/></svg><span class="rail-label">Sign out</span></button>`)
		if strings.Contains(rail, "denyfirst") || strings.Contains(rail, "credit") {
			t.Fatalf("%s: the maker's line is still in the menu:\n%s", path, rail)
		}
		if strings.Count(page, `class="colophon"`) != 1 || !strings.Contains(page, colophon) || strings.Index(page, colophon) < strings.Index(page, "<h1>") {
			t.Fatalf("%s: the page does not end with the maker's line, once:\n%s", path, page)
		}
	}
	// The two names are drawn as their marks: the weight and spacing of
	// each, denyfirst's "deny" and stop in its red, Borte's stop in its blue.
	holds(t, string(assets[stylePath].body),
		`.colophon .org, .colophon .product { font-weight: 750; letter-spacing: -0.04em; color: var(--ink); }`,
		`.colophon .org-deny, .colophon .org-stop { color: var(--brand); }`,
		`.wordmark-stop { color: var(--tool); }`)
	// The sign-in page has no menu and no foot.
	if body := l.do(call{method: "GET", path: "/sign-in", from: leylaAt}).Body.String(); strings.Contains(body, "colophon") || strings.Contains(body, "data-rail") {
		t.Fatalf("sign-in:\n%s", body)
	}
}
