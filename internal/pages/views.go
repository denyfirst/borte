package pages

import (
	"bytes"
	"errors"
	"hash/fnv"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/web"
)

// views are the admin pages, parsed once from the templates in the binary.
// html/template escapes every value for where it stands. Each page links
// the static files by their versioned paths: the head through "asset", and
// the icons wherever an icon stands.
var views = parseViews(template.New("").Funcs(template.FuncMap{
	"asset":   versioned,
	"iso":     func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
	"when":    when,
	"date":    func(t time.Time) string { return t.UTC().Format("2 January 2006") },
	"dated":   func(t time.Time) string { return t.UTC().Format("2 Jan 2006") },
	"hhmm":    func(t time.Time) string { return t.UTC().Format("15:04 UTC") },
	"version": version,
	// places counts places: "1 place", "3 places".
	"places": func(n int) string {
		if n == 1 {
			return "1 place"
		}
		return strconv.Itoa(n) + " places"
	},
	// split cuts a fingerprint at its colons, where a line may break.
	"split": func(s string) []string { return strings.Split(s, ":") },
	// labels cuts a DNS name at its dots, where a line may break.
	"labels": func(s string) []string { return strings.Split(s, ".") },
	// lower starts a sentence of the page's inside another.
	"lower": func(s string) string {
		if s == "" {
			return s
		}
		return strings.ToLower(s[:1]) + s[1:]
	},
}))

// parseViews parses every template in the binary into t, each with its
// icons linked by the icons' versioned path. A template that cannot be read
// or parsed stops Borte as it starts.
func parseViews(t *template.Template) *template.Template {
	files, err := fs.Glob(web.Templates, "templates/*.html")
	if err != nil || len(files) == 0 {
		panic("no templates in the binary")
	}
	icons := versioned(iconsPath)
	for _, file := range files {
		text, err := fs.ReadFile(web.Templates, file)
		if err != nil {
			panic(err)
		}
		template.Must(t.New(path.Base(file)).Parse(strings.ReplaceAll(string(text), iconsPath+"#", icons+"#")))
	}
	return t
}

// version marks the step of an order running with a number, which the page
// compares as it stands, with nothing escaped.
func version(step string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(step))
	return h.Sum32()
}

// frame is what every page's head needs.
type frame struct {
	Title  string
	Theme  string // "light", "dark", or "" to follow the system
	Folded bool   // the admin folded the menu to its icons
	CSRF   string // only on a signed-in page
}

// theme is the scheme the admin chose, from its cookie.
func theme(r *http.Request) string {
	if c, err := r.Cookie(ThemeCookie); err == nil && (c.Value == "light" || c.Value == "dark") {
		return c.Value
	}
	return ""
}

// folded says the admin folded the menu, from its cookie. Any other value
// is the menu open.
func folded(r *http.Request) bool {
	c, err := r.Cookie(RailCookie)
	return err == nil && c.Value == "folded"
}

// render writes a page. A page that fails to render is not sent half.
func (a *adminPages) render(w http.ResponseWriter, status int, name string, data any) {
	var b bytes.Buffer
	if err := views.ExecuteTemplate(&b, name, data); err != nil {
		a.Log.Error("rendering a page", "page", name, "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not draw this page.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

type signInView struct {
	frame
	Admin  string // the admin this device signs in, or "" for none
	Device string
	Until  int64 // sign-in is closed until then, Unix seconds
	Say    string
	// Passkeys says the admin keeps a passkey, which the page offers first.
	Passkeys bool
}

// signInPage is the sign-in page, which names the admin by the device it is
// asked from. A device that is no admin's admin device is told so.
func (a *adminPages) signInPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.session(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	from, ok := peer(r)
	if !ok {
		plain(w, http.StatusBadRequest, "Borte could not tell where this came from.")
		return
	}
	v := signInView{frame: frame{Title: "Sign in", Theme: theme(r)}, Device: from.String()}
	var ad admins.Admin
	err := a.Store.View(func(tx *bolt.Tx) error {
		var err error
		if ad, err = a.deviceAdmin(tx, from); err != nil {
			return err
		}
		kept, err := passkey.List(tx, passkey.Admin(ad.ID))
		v.Passkeys = len(kept) > 0
		return err
	})
	switch {
	case errors.Is(err, errNotAdmin):
		a.render(w, http.StatusForbidden, "sign-in", v)
		return
	case err != nil:
		a.Log.Error("reading the admins", "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not read its admins.")
		return
	}
	v.Admin = ad.Name
	if now := a.Now(); ad.Wait > now.Unix() {
		v.Until = ad.Wait
		v.Say = "Too many wrong tries in a row, so sign-in is closed until " + clock(time.Unix(ad.Wait, 0)) + "."
	}
	a.render(w, http.StatusOK, "sign-in", v)
}

type adminRow struct {
	Name, Initials string
	Tint           int
	Device         string
	Here, InSet    bool
	Now            bool      // signed in now
	SignedIn       time.Time // the last sign-in; zero for never
	Ago            string    // how long ago that was, in short
	Closed         time.Time // sign-in is closed until then; zero if open
	RecoveryLeft   int
	// Codes has one mark for each recovery code an admin is given, true
	// for each one left, so the page draws how many are gone.
	Codes    []bool
	Passkeys int // how many passkeys they have
}

// shell is what every signed-in page's frame shows: the menu, with how many
// people, devices and places there are, and the admin signed in, with their
// session's clock.
type shell struct {
	frame
	Name   string // the pages' name
	Page   string // the menu's current page
	Me     adminRow
	Ends   int64  // the session ends then, Unix seconds
	Left   int    // and that many minutes from now
	Counts counts // how many people and places the menu shows
	// Gate is "warn" or "bad" when a certificate, the daily backup, the
	// notices or the release that runs need a look, which the menu marks
	// beside the gate; "" otherwise. GateSay names it.
	Gate, GateSay string
	// CopyLost says that the audit log's copy does not arrive, which the menu
	// marks beside the log.
	CopyLost bool
	// Own is "open" or "locked" while the session's device reaches a place
	// that needs its person's code, and "" otherwise. OwnUntil is when an
	// open window ends; OwnWindow is how long an unlock lasts.
	Own       string
	OwnUntil  time.Time
	OwnWindow string
	// Passkeys says the admin keeps a passkey, which the dialogs that ask
	// for a code offer first (ADR 0011).
	Passkeys bool
}

// counts are kept apart from a page's own lists, which a field of the same
// name would hide them behind.
type counts struct{ People, Devices, Places int }

// shellFor draws the frame of a page for a signed-in admin.
func (a *adminPages) shellFor(r *http.Request, tx *bolt.Tx, in signedIn, page, title string) shell {
	ends := in.Ends()
	s := shell{frame: frame{Title: title, Theme: theme(r), Folded: folded(r), CSRF: in.CSRF()}, Name: a.Name, Page: page,
		Me:   adminRow{Name: in.admin.Name, Initials: initials(in.admin.Name), Tint: tint(in.admin.ID), Device: in.admin.Device.String()},
		Ends: ends.Unix(), Left: int((ends.Sub(a.Now()) + time.Minute - 1) / time.Minute), Counts: counts{People: tx.Bucket(store.People).Stats().KeyN, Devices: tx.Bucket(store.Devices).Stats().KeyN, Places: tx.Bucket(store.Places).Stats().KeyN}}
	s.Gate, s.GateSay = marked(a.certificates(tx), a.backups(tx), a.notices(tx), a.updates(tx))
	_, s.CopyLost = a.copyOf(tx)
	if kept, err := passkey.List(tx, passkey.Admin(in.admin.ID)); err == nil {
		s.Passkeys = len(kept) > 0
	}
	now := a.Now()
	if d, scope, ok := a.ownDevice(tx, in, now); ok {
		s.Own, s.OwnWindow = "locked", hours(scope.Window)
		if p, live := a.seenNow()[d.Key]; live && p.Unlocked > now.Unix() {
			s.Own, s.OwnUntil = "open", time.Unix(p.Unlocked, 0)
		}
	}
	return s
}

// ownDevice is the device the session is on, by its address and key, and
// its scope as an unlock opens it. ok is true only while it is a person's
// and reaches a place that needs their code.
func (a *adminPages) ownDevice(tx *bolt.Tx, in signedIn, now time.Time) (people.Device, people.Scope, bool) {
	all, err := people.Devices(tx)
	if err != nil {
		return people.Device{}, people.Scope{}, false
	}
	for _, d := range all {
		if d.Addr != in.Device || d.Key != in.Key || !d.Assigned() {
			continue
		}
		reached, err := people.Reached(tx, a.Ceiling, now)
		if err != nil {
			return people.Device{}, people.Scope{}, false
		}
		s, ok := reached[d.ID]
		return d, s, ok && s.Window != 0
	}
	return people.Device{}, people.Scope{}, false
}

// certificates draws the certificate cards from what borted says, in tx:
// the pages', when borted says and they have one, then the web places',
// when borted has a renewer for it. Each names itself when there are two.
func (a *adminPages) certificates(tx *bolt.Tx) []*certView {
	var cards []*certView
	if a.Certificate != nil {
		if v := certOf(a.Certificate(tx), a.Name, a.Now()); v != nil {
			cards = append(cards, v)
		}
	}
	if a.PlacesCertificate != nil {
		if c, ok := a.PlacesCertificate(tx); ok {
			c.Places = true
			cards = append(cards, certOf(c, a.Name, a.Now()))
		}
	}
	for _, v := range cards {
		v.Eyebrow = len(cards) > 1
	}
	return cards
}

// marked is how the menu marks the gate for cards: the worst tone that
// needs a look, and which card it is; "" when none does. A web places' card
// that waits for its first certificate needs none, and neither does a gate
// where root has turned no daily backup or no notices on: its own page says
// that.
func marked(cards []*certView, b *backupView, n *noticesView, u *updatesView) (tone, say string) {
	rank := map[string]int{"warn": 1, "bad": 2}
	for _, v := range cards {
		if rank[v.Tone] > rank[tone] {
			tone, say = v.Tone, "The certificate needs a look"
			if v.Places {
				say = "The web places' certificate needs a look"
			}
		}
	}
	if b != nil && b.Daily && rank[b.Tone] > rank[tone] {
		tone, say = b.Tone, "The daily backup needs a look"
	}
	if n != nil && rank[n.Tone] > rank[tone] {
		tone, say = n.Tone, "The notices need a look"
	}
	if u != nil && rank[u.Tone] > rank[tone] {
		tone, say = u.Tone, u.Mark
	}
	return tone, say
}

type gateView struct {
	shell
	Facts      gateFacts
	Admins     []adminRow
	Mine       ownPasskeys // the signed-in admin's own passkeys
	FreshUntil int64       // when the session's last code stops counting; 0 for never
	Out        outView
	Certs      []*certView
	Records    []*recordView // what somebody has to write for Certs, by hand
	Backups    *backupView   // nil when borted cannot say
	Notices    *noticesView  // nil when borted cannot say
	Updates    *updatesView  // nil when borted does not say
}

// gateFacts are the gate's page's first row, beside the pages' name.
type gateFacts struct {
	Host, Port string // the endpoint devices dial: what the internet sees
	Block      netip.Prefix
	Installed  time.Time
}

// gate is the gate's page: the gate itself, who runs Borte, and the switch
// for the worst day.
func (a *adminPages) gate(w http.ResponseWriter, r *http.Request, in signedIn) {
	var all []admins.Admin
	v := gateView{Facts: gateFacts{Block: a.Gate.Block, Installed: a.Gate.Installed}}
	v.Facts.Host, v.Facts.Port, _ = net.SplitHostPort(a.Enrol.Endpoint)
	var counts map[string]int
	if err := a.Store.View(func(tx *bolt.Tx) error {
		var err error
		if all, err = admins.List(tx); err != nil {
			return err
		}
		if counts, err = passkey.Count(tx, true); err != nil {
			return err
		}
		if v.Mine, err = ownOf(tx, in); err != nil {
			return err
		}
		if !in.Fresh.IsZero() {
			v.FreshUntil = in.FreshUntil().Unix()
		}
		v.shell = a.shellFor(r, tx, in, "gate", "The gate")
		v.Certs = a.certificates(tx)
		v.Records = recordsOf(v.Certs, a.Now())
		v.Backups = a.backups(tx)
		v.Notices = a.notices(tx)
		v.Updates = a.updates(tx)
		v.Out = outSays(v.Counts.Devices)
		return nil
	}); err != nil {
		a.Log.Error("reading the admins", "why", err.Error())
		plain(w, http.StatusInternalServerError, "Borte could not read its admins.")
		return
	}
	now := a.Now()
	for _, ad := range all {
		row := adminRow{Name: ad.Name, Initials: initials(ad.Name), Tint: tint(ad.ID), Device: ad.Device.String(),
			Here: ad.ID == in.admin.ID, InSet: a.InSet(ad.Device, ad.DeviceKey), Now: a.Sessions.Open(ad.ID, now),
			RecoveryLeft: min(ad.RecoveryLeft, factor.RecoveryCodes), Passkeys: counts[ad.ID]}
		if ad.SignedIn > 0 {
			row.SignedIn = time.Unix(ad.SignedIn, 0)
			row.Ago = lately(row.SignedIn, now)
		}
		if ad.Wait > now.Unix() {
			row.Closed = time.Unix(ad.Wait, 0)
		}
		row.Codes = make([]bool, factor.RecoveryCodes)
		for i := range row.RecoveryLeft {
			row.Codes[i] = true
		}
		v.Admins = append(v.Admins, row)
	}
	a.render(w, http.StatusOK, "gate", v)
}

// initials are the first letters of a name's first two words.
func initials(name string) string {
	var out []rune
	for _, word := range strings.Fields(name) {
		for _, r := range word {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				out = append(out, unicode.ToUpper(r))
				break
			}
		}
		if len(out) == 2 {
			break
		}
	}
	if len(out) == 0 {
		return "?"
	}
	return string(out)
}

// tint picks one of the faces' six colours by an admin's ID, so it stays
// the same on every page.
func tint(id string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return int(h.Sum32()%6) + 1
}
