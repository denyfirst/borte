package pages

// Pages that keep up with the gate. The unlock page, the sign-in page and
// the admin pages check, every 15 seconds while in view and at once on
// coming back, whether what they show has changed, and load anew when it
// has, unless a dialog is open or something is being typed. The page that
// watches a device checks every five seconds. A page carries
// its state: a digest of the page as drawn, leaving out what changes with
// the clock alone, such as "Signs out in 12 min", and of this start of
// borted, so a page drawn before borted started again loads anew. A check
// asks the same address with the Borte-Live header and gets the state of
// the page as it would be drawn now.
//
// Neither a check nor a page loaded anew counts as a click: an admin's
// session still ends 15 minutes after the last thing they did, however
// often the gate changes under an open page ([ADR 0007]).
//
// [ADR 0007]: https://github.com/denyfirst/borte/blob/main/docs/adr/0007-admin-pages-and-sign-in.md

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"
)

// liveHeader marks a page's check of its own state. No link or form sends
// it, and a browser lets another site send it only if this one agrees,
// which it never does.
const liveHeader = "Borte-Live"

// checking says the request is a page's check of its own state: a GET from
// these pages' script, which the browser says came from these pages.
func checking(r *http.Request) bool {
	return r.Method == http.MethodGet && r.Header.Get(liveHeader) == "1" && r.Header.Get("Sec-Fetch-Site") == "same-origin"
}

// byPerson says a person asked for the request. A page's check is never asked
// for, and nor is a page the browser loads that no one asked for: the
// browser says Sec-Fetch-User for each navigation a person starts, and
// leaves it out when a page loads itself anew, because it changed or at a
// time it waited for. A request that says nothing of where it came from
// counts as asked, as before.
func byPerson(r *http.Request) bool {
	if checking(r) {
		return false
	}
	return r.Header.Get("Sec-Fetch-Mode") != "navigate" || r.Header.Get("Sec-Fetch-User") == "?1"
}

// ticking is what a page shows that changes with the clock alone, or with
// the session's own last click: an element marked data-ticks, with plain
// text in it or nothing, and the times a page keeps for its script to count
// down to.
var ticking = regexp.MustCompile(`<[a-z]+\s[^>]*\bdata-ticks\b[^>]*(?:/>|>[^<]*</[a-z]+>)|\sdata-(?:ends|fresh-until)="[^"]*"`)

// boot is drawn once each time borted starts, and goes into every page's
// state: a page drawn before borted started again holds a state no page
// has now, so it loads anew. The challenges such a page asked for before
// the tap went with the process that gave them ([ADR 0011]).
//
// [ADR 0011]: https://github.com/denyfirst/borte/blob/main/docs/adr/0011-passkeys.md
var boot = func() (b [16]byte) {
	_, _ = rand.Read(b[:])
	return b
}()

// stateOf is the state of a page as drawn: a digest of this start of
// borted and of the page without what ticks.
func stateOf(page []byte) string {
	h := sha256.New()
	h.Write(boot[:])
	h.Write(ticking.ReplaceAll(page, nil))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// keepingUp serves a page that keeps up with the gate. Drawn, the page carries
// its state in <meta name="borte-live">; checked, the answer is that state
// alone, as {"live": "..."}. Anything else the handler answers, such as
// the way to the sign-in page or a file, goes out as it is.
func keepingUp(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := &drawing{w: w, header: http.Header{}}
		h(p, r)
		if p.through || p.status == 0 {
			return
		}
		page := p.body.Bytes()
		state := stateOf(page)
		for k, v := range p.header {
			w.Header()[k] = v
		}
		// The body sent is not the one drawn: the page gains its state, or
		// the check gets the state alone.
		w.Header().Del("Content-Length")
		if checking(r) {
			w.Header().Set("Cache-Control", "no-store")
			answerState(w, state)
			return
		}
		w.WriteHeader(p.status)
		if r.Method != http.MethodHead {
			_, _ = w.Write(bytes.Replace(page, []byte("</head>"), []byte(`<meta name="borte-live" content="`+state+`"></head>`), 1))
		}
	}
}

// answerState answers a check with a page's state.
func answerState(w http.ResponseWriter, state string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"live":"` + state + `"}` + "\n"))
}

// drawing keeps a page as its handler draws it, to add its state. An answer
// that is not a page, or not a whole one, goes straight out.
type drawing struct {
	w       http.ResponseWriter
	header  http.Header
	status  int
	through bool
	body    bytes.Buffer
}

func (p *drawing) Header() http.Header { return p.header }

func (p *drawing) WriteHeader(status int) {
	if p.status != 0 {
		return
	}
	p.status = status
	if status == http.StatusOK && strings.HasPrefix(p.header.Get("Content-Type"), "text/html") {
		return
	}
	p.through = true
	for k, v := range p.header {
		p.w.Header()[k] = v
	}
	p.w.WriteHeader(status)
}

func (p *drawing) Write(b []byte) (int, error) {
	if p.status == 0 {
		p.WriteHeader(http.StatusOK)
	}
	if p.through {
		return p.w.Write(b)
	}
	return p.body.Write(b)
}

// FlushError sends on what an answer that is not a page has so far, as the
// audit log's copy does; a page is sent whole, so there is nothing to send.
func (p *drawing) FlushError() error {
	if p.status == 0 {
		p.WriteHeader(http.StatusOK)
	}
	if !p.through {
		return nil
	}
	return http.NewResponseController(p.w).Flush()
}
