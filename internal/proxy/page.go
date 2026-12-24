package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/netip"
	"regexp"
	"strings"

	"github.com/denyfirst/borte/internal/proxywire"
	"github.com/denyfirst/borte/web"
)

// state is what a device gets at a name: the app, or why borte-proxy shows
// a page of its own instead.
type state string

const (
	opens   state = "opens"   // the app
	locked  state = "locked"  // the device's unlock window is closed, at any name
	none    state = "none"    // no place at this name for this device, or no answer from borte-netd
	stalled state = "stalled" // the app did not answer
	stopped state = "stopped" // the app's certificate changed
)

var statuses = map[state]int{
	locked:  http.StatusForbidden,
	none:    http.StatusNotFound,
	stalled: http.StatusBadGateway,
	stopped: http.StatusServiceUnavailable,
}

// view is what a page shows. It says nothing of a place to a device that
// may not open it: the page for none is made from the name asked for alone.
type view struct {
	State  state
	Title  string
	Gate   string     // the pages' name, the only one the page links
	Asked  []string   // the labels of the name asked for (locked, none)
	Device netip.Addr // the device's tunnel address (all but none)
	Name   string     // the place's name and its icon (stalled, stopped)
	Icon   string
}

// newView returns st's view for device at asked. pl is the place there,
// and is looked at only for a state its own device may see.
func newView(st state, gate, asked string, device netip.Addr, pl proxywire.Place) view {
	v := view{State: st, Gate: gate}
	switch st {
	case locked:
		v.Title, v.Asked, v.Device = "Locked", strings.Split(asked, "."), device
	case stalled:
		v.Title, v.Device, v.Name, v.Icon = pl.Name+" is not answering", device, pl.Name, pl.Icon
	case stopped:
		v.Title, v.Device, v.Name, v.Icon = pl.Name+" is stopped", device, pl.Name, pl.Icon
	default:
		v.State, v.Title, v.Asked = none, "No place here", strings.Split(asked, ".")
	}
	return v
}

// line is the page in one line, for whoever asks for something that is no
// page: an app left open in a tab asks for its data again and again.
func (v view) line() string {
	switch v.State {
	case locked:
		return "This device is locked. Unlock it on Borte's page, https://" + v.Gate + "/"
	case stalled, stopped:
		return v.Title + "."
	}
	return "This device has no place at this name."
}

// The page is one document that fetches nothing: at a name it does not
// open, borte-proxy answers every path the same, so a file the page asked
// for would be the page again. Its font is inside its style sheet and its
// icons are drawn where they stand.
var (
	pageStyle = func() string {
		const font = `url("schibsted-grotesk.woff2")`
		if strings.Count(web.PlaceStyle, font) != 1 {
			panic("proxy: the page's style sheet does not name its font once")
		}
		return strings.Replace(web.PlaceStyle, font, `url("data:font/woff2;base64,`+base64.StdEncoding.EncodeToString(web.Font)+`")`, 1)
	}()
	pageCSP = func() string {
		sum := sha256.Sum256([]byte(pageStyle))
		return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; " +
			"font-src data:; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	}()
	pageIcons = func() map[string]string {
		icons := map[string]string{}
		for _, m := range regexp.MustCompile(`<symbol id="([a-z-]+)" (viewBox="[0-9 ]+")>(.*)</symbol>`).FindAllSubmatch(web.Icons, -1) {
			icons[string(m[1])] = string(m[2]) + ">" + string(m[3])
		}
		return icons
	}()
	pageTemplate = template.Must(template.New("place").Funcs(template.FuncMap{
		// #nosec G203 -- each of these is a file of this binary, and none
		// holds anything a request or the table brought.
		"style": func() template.CSS { return template.CSS(pageStyle) },
		"tab": func() template.URL {
			return template.URL("data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(web.Icon)) // #nosec G203
		},
		"icon": icon,
	}).Parse(web.Place))
)

// icon draws one of Borte's icons where it stands; one Borte has not is an
// empty square.
func icon(id string, size ...string) template.HTML {
	drawn, ok := pageIcons[id]
	if !ok {
		drawn = ">"
	}
	class := strings.Join(append([]string{"icon"}, size...), " ")
	return template.HTML(`<svg class="` + class + `" aria-hidden="true" ` + drawn + `</svg>`) // #nosec G203 -- icons.svg's own shapes, and a size only place.html names.
}

// hsts goes on every answer, an app's that sets none included. It is for the
// name asked for alone; the pages hold every name under theirs to HTTPS.
var hsts = [2]string{"Strict-Transport-Security", "max-age=31536000"}

// ownHeaders go on every answer borte-proxy gives itself.
var ownHeaders = [][2]string{
	{"Content-Security-Policy", pageCSP},
	hsts,
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "no-referrer"},
	{"Cross-Origin-Resource-Policy", "same-origin"},
	{"X-Frame-Options", "DENY"},
	{"Cache-Control", "no-store"},
}

// changed is a cookie for the name asked for alone. It says nothing, and is
// gone after a second: only that it was set counts.
const changed = "__Host-borte-closed=1; Path=/; Max-Age=1; Secure; HttpOnly; SameSite=Strict"

// answer shows v: the page to a browser that opens one, and its one line to
// anything a page or a program asks for besides.
func answer(w http.ResponseWriter, r *http.Request, v view) error {

	if d := r.Header.Get("Sec-Fetch-Dest"); d != "" && d != "document" {
		sentence(w, statuses[v.State], v.line())
		return nil
	}
	var page bytes.Buffer
	if err := pageTemplate.ExecuteTemplate(&page, "place", v); err != nil {
		sentence(w, statuses[v.State], v.line())
		return err
	}
	setOwn(w)
	if v.State == locked || v.State == none {
		// The browser forgets the pages it kept of this name, so "back" does
		// not bring the app up again on a device that may not open it. The one
		// line above does not ask for this: an app left open in a tab would
		// have the browser do it at every try.
		w.Header().Set("Clear-Site-Data", `"cache"`)
		// It forgets before it leaves the app's page, and may keep that one
		// whole just after. A page that says no-store, as each app's does by
		// isPage, it drops all the same once a cookie changed.
		w.Header().Set("Set-Cookie", changed)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(statuses[v.State])
	_, _ = w.Write(page.Bytes())
	return nil
}

// sentence answers with one line of plain text, in Borte's own words: never
// what a request asked for.
func sentence(w http.ResponseWriter, status int, line string) {
	setOwn(w)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(line + "\n")) // #nosec G705 -- plain text with nosniff, and nothing in it is the request's.
}

func setOwn(w http.ResponseWriter) {
	for _, kv := range ownHeaders {
		w.Header().Set(kv[0], kv[1])
	}
}
