package proxy

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/denyfirst/borte/internal/proxywire"
	"github.com/denyfirst/borte/web"
)

var phone = netip.MustParseAddr("10.77.0.14")

// drawn is the page for st as a browser that opens one gets it.
func drawn(t *testing.T, st state, asked string, pl proxywire.Place) *httptest.ResponseRecorder {
	t.Helper()
	w, r := httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Sec-Fetch-Dest", "document")
	if err := answer(w, r, newView(st, gate, asked, phone, pl)); err != nil {
		t.Fatal(err)
	}
	return w
}

// Each page says what its approved design says, with its own status.
func TestEachOfBorteProxysPagesSaysWhy(t *testing.T) {
	wiki := place(5, "wiki", own)
	wiki.Name = "Wiki"
	asked := "wiki.<wbr>gate.<wbr>example.<wbr>org"
	for st, want := range map[state]struct {
		status int
		has    []string
		hasNot []string
	}{
		locked: {403, []string{"<title>Locked · borte</title>", "<h1>Locked</h1>", asked, "10.77.0.14", "Web places", "need your code",
			"Unlock on Borte's page, then open this address again.", `href="https://gate.example.org/"`}, []string{"Wiki"}},
		none: {404, []string{"<h1>No place here</h1>", asked, "This device has no place at this name.", "Your places"},
			[]string{"Wiki", "10.77.0.14"}},
		stalled: {502, []string{"<h1>Wiki is not answering</h1>", "10.77.0.14", "kind places stalled", `href="">Try again</a>`}, []string{asked}},
		stopped: {503, []string{"<h1>Wiki is stopped</h1>", "10.77.0.14", "kind places stopped", "certificate changed", "Your places"}, []string{asked}},
	} {
		w := drawn(t, st, "wiki."+gate, wiki)
		body := w.Body.String()
		if w.Code != want.status || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("%s: %d, %s", st, w.Code, w.Header().Get("Content-Type"))
		}
		for _, s := range want.has {
			if !strings.Contains(body, s) {
				t.Errorf("%s: the page lacks %q", st, s)
			}
		}
		for _, s := range want.hasNot {
			if strings.Contains(body, s) {
				t.Errorf("%s: the page says %q", st, s)
			}
		}
	}
	// The place's own icon is on its page, and every icon a place may have
	// can be drawn.
	if len(pageIcons) != strings.Count(string(web.Icons), "<symbol ") {
		t.Errorf("%d icons read", len(pageIcons))
	}
	for _, i := range proxywire.Icons {
		wiki.Icon = i
		if pageIcons[i] == "" || !strings.Contains(drawn(t, stalled, "wiki."+gate, wiki).Body.String(), `<span class="kind places stalled">`+string(icon(i))) {
			t.Errorf("%s is not drawn", i)
		}
	}
}

// Every path of a place borte-proxy does not open is the same answer, so
// its page can fetch nothing: its style sheet, font and icons are in it,
// its Content Security Policy takes that style sheet alone, and nothing in
// it runs.
func TestBorteProxysPageCarriesAllItNeeds(t *testing.T) {
	for _, st := range []state{locked, none, stalled, stopped} {
		w := drawn(t, st, "wiki."+gate, place(5, "wiki", own))
		body := w.Body.String()
		style := regexp.MustCompile(`(?s)<style>(.*)</style>`).FindStringSubmatch(body)
		if style == nil || strings.Count(body, "<style>") != 1 {
			t.Fatalf("%s: no one style sheet", st)
		}
		sum := sha256.Sum256([]byte(style[1]))
		want := "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; font-src data:; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
		if got := w.Header().Get("Content-Security-Policy"); got != want {
			t.Errorf("%s: the policy is %q\nwant %q", st, got, want)
		}
		for _, banned := range []string{"<script", "<use", " src=", " style=", "http-equiv", "javascript:"} {
			if strings.Contains(body, banned) {
				t.Errorf("%s: the page carries %s", st, banned)
			}
		}
		for _, m := range regexp.MustCompile(`(?:href="|url\(")([^"]*)"`).FindAllStringSubmatch(body, -1) {
			if u := m[1]; u != "" && u != "https://"+gate+"/" && !strings.HasPrefix(u, "data:font/woff2;base64,") && !strings.HasPrefix(u, "data:image/svg&#43;xml;base64,") && !strings.HasPrefix(u, "data:image/svg+xml;base64,") {
				t.Errorf("%s: the page names %.60s", st, u)
			}
		}
		for h, v := range map[string]string{
			"Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
			"Cross-Origin-Resource-Policy": "same-origin", "X-Frame-Options": "DENY", "Cache-Control": "no-store",
		} {
			if w.Header().Get(h) != v {
				t.Errorf("%s: %s is %q", st, h, w.Header().Get(h))
			}
		}
	}
}

// A device that may not open an app is shown a page that has the browser
// forget what it kept of the app, its cache alone: not its cookies, which
// the app keeps for the next time. A cookie that is over in a second has it
// drop the page just left. An app that is only not answering, or stopped,
// loses nothing, and neither does one whose open page asks for its data
// again and again.
func TestTheBrowserForgetsAnAppTheDeviceMayNotOpen(t *testing.T) {
	pl := place(5, "wiki", own)
	const cookie = "__Host-borte-closed=1; Path=/; Max-Age=1; Secure; HttpOnly; SameSite=Strict"
	for st, want := range map[state][2]string{locked: {`"cache"`, cookie}, none: {`"cache"`, cookie}, stalled: {}, stopped: {}} {
		h := drawn(t, st, "wiki."+gate, pl).Header()
		if got := [2]string{strings.Join(h.Values("Clear-Site-Data"), "; "), strings.Join(h.Values("Set-Cookie"), " and ")}; got != want {
			t.Errorf("%s: the page's Clear-Site-Data and cookie are %q, want %q", st, got, want)
		}
		w, r := httptest.NewRecorder(), httptest.NewRequest("GET", "/api", nil)
		r.Header.Set("Sec-Fetch-Dest", "empty")
		if err := answer(w, r, newView(st, gate, "wiki."+gate, phone, pl)); err != nil || w.Header().Values("Clear-Site-Data") != nil || w.Header().Values("Set-Cookie") != nil {
			t.Errorf("%s: the one line has the browser forget: %v, %v", st, w.Header(), err)
		}
	}
}

// A place's name is text on its page, whatever it holds.
func TestAPlacesNameIsOnlyText(t *testing.T) {
	pl := place(5, "wiki", own)
	pl.Name = `<img src=x onerror="a()">`
	if !pl.Valid() {
		t.Fatal("no name Borte keeps: the test proves nothing")
	}
	for _, st := range []state{stalled, stopped} {
		if body := drawn(t, st, "wiki."+gate, pl).Body.String(); strings.Contains(body, "<img") || !strings.Contains(body, "&lt;img") {
			t.Errorf("%s: the name is not escaped", st)
		}
	}
}

// What a page or a program fetches besides pages gets the same status in
// one line, so an app left open in a tab does not take a page at every try.
func TestWhatIsNoPageGetsOneLine(t *testing.T) {
	pl := place(5, "wiki", own)
	pl.Name = "Wiki"
	for st, want := range map[state]string{
		locked:  "This device is locked. Unlock it on Borte's page, https://gate.example.org/\n",
		none:    "This device has no place at this name.\n",
		stalled: "Wiki is not answering.\n",
		stopped: "Wiki is stopped.\n",
	} {
		for _, dest := range []string{"empty", "image", "script", "iframe", "websocket"} {
			w, r := httptest.NewRecorder(), httptest.NewRequest("GET", "/api", nil)
			r.Header.Set("Sec-Fetch-Dest", dest)
			if err := answer(w, r, newView(st, gate, "wiki."+gate, phone, pl)); err != nil {
				t.Fatal(err)
			}
			if w.Code != statuses[st] || w.Body.String() != want || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
				w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("%s for %s: %d %q %v", st, dest, w.Code, w.Body.String(), w.Header())
			}
		}
		// A browser too old to say what it asks for gets the page.
		w := httptest.NewRecorder()
		if err := answer(w, httptest.NewRequest("GET", "/", nil), newView(st, gate, "wiki."+gate, phone, pl)); err != nil || !strings.Contains(w.Body.String(), "<!doctype html>") {
			t.Errorf("%s, unsaid: %v, %.40q", st, err, w.Body.String())
		}
	}
}
