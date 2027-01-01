package pages

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/admins"
	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/ceiling"
	"github.com/denyfirst/borte/internal/grants"
	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/people"
	"github.com/denyfirst/borte/internal/seal"
	"github.com/denyfirst/borte/internal/session"
	"github.com/denyfirst/borte/internal/store"
	"github.com/denyfirst/borte/internal/why"
	"github.com/denyfirst/borte/internal/window"
)

// The admin pages' cookies and header. A __Host- cookie is the pages'
// name's alone: it carries no Domain, so no web place under the name can
// set or read it.
const (
	SessionCookie = "__Host-borte"
	ThemeCookie   = "__Host-borte-theme"
	RailCookie    = "__Host-borte-rail"
	CSRFHeader    = "Borte-CSRF"
	// maxJSON bounds a request to the admin pages' API.
	maxJSON = 1 << 10
)

// AdminConfig is what the admin pages need.
type AdminConfig struct {
	Name     string // the pages' name
	Store    *store.Store
	Keys     *seal.Keys
	Sessions *session.Store
	// InSet reports whether the device at addr with that public key is in
	// the admin-device set as borte-netd last gave it whole.
	InSet func(addr netip.Addr, key [32]byte) bool
	// Revoked takes the device at addr with that public key out of the
	// admin-device set once the pages revoked it, so InSet says so at once
	// rather than at the next read of borte-netd's devices.
	Revoked func(addr netip.Addr, key [32]byte)
	// Added puts the device at addr with that public key among Peers once
	// the pages enrolled it, so its person can use the unlock page at once
	// rather than after the next read of borte-netd's devices.
	Added func(addr netip.Addr, key [32]byte)
	// Ceiling is systemd's copy of the ceiling. The Places page shows it
	// and refuses a place outside it; borte-netd checks every grant again.
	Ceiling *ceiling.Ceiling
	// Enrol is what a new device's configuration needs, from the settings
	// the installer wrote.
	Enrol Enrolment
	// Gate is what the gate's page says of the gate itself, from the same
	// settings.
	Gate Gate
	// Release is the release that runs here, or version.Development. The
	// gate's page says what the gate knows of a newer one; "" shows nothing
	// of it.
	Release string
	// Certificate is what borted says of the pages' certificate, read in
	// the page's transaction. The gate's page shows it, and the menu marks
	// the gate when it needs a look. Nil shows no certificate.
	Certificate func(tx *bolt.Tx) Cert
	// RenewNow, when not nil, starts an order for the pages' certificate now,
	// once record has kept who asked, or says why not: ErrRenewRunning,
	// ErrRenewOff, a *RenewLater, or record's error.
	RenewNow func(record func() error) error
	// PlacesCertificate is what borted says of the web places' wildcard, as
	// Certificate is of the pages'; its card follows theirs. Nil, or a
	// false second answer, shows none: borted has no web places' renewer.
	PlacesCertificate func(tx *bolt.Tx) (Cert, bool)
	// RenewPlaces is RenewNow for the web places' wildcard.
	RenewPlaces func(record func() error) error
	// AskRecord, when not nil, asks for the DNS records somebody writes by hand
	// for both, or has Borte look for the ones it showed. record keeps who asked
	// when Borte shows a new one. It says why not as RenewNow does, or
	// ErrRecordEarly.
	AskRecord func(record func() error) error
	// Grants keeps borte-netd's grants as the store says. Each change to
	// people, groups, places or devices syncs them once it is kept.
	Grants *grants.Syncer
	// Windows opens and ends devices' unlock windows: an admin's sign-in
	// opens the window of the device they signed in on (ADR 0010).
	Windows *window.Windows
	// Peers is borte-netd's devices as last read whole, with what Revoked
	// and Added said since, for what the pages say about them; it returns
	// nil until the first read.
	Peers func() []netwire.PeerInfo
	Now   func() time.Time
	Log   *slog.Logger
	// Origin is what a request's Origin must be. It is https:// and the
	// name unless set, which only tests and the design server do.
	Origin string
	// Look has borte-proxy look at the certificate the app at shows when it
	// is asked for name (ADR 0006), which borted may not reach itself. Nil
	// offers no places Borte opens: borted leaves it nil when it runs
	// without borte-proxy, so no admin adds a place that no one can open.
	Look func(ctx context.Context, at netip.AddrPort, name string) (appcert.Cert, error)
	// Passkeys holds the passkey challenges borted gives, shared with the
	// unlock page's.
	Passkeys *passkey.Challenges
	// Signs is what borted remembers of the device at addr with that public
	// key, for the page that says why it does not connect (ADR 0017).
	Signs func(addr netip.Addr, key [32]byte) why.Signs
	// Fresh has borted read borte-netd's devices anew for that page, unless
	// it just did, and waits for them a moment at most.
	Fresh func(ctx context.Context)
}

// Gate is what the gate's page says of the gate besides the pages' name and
// the endpoint.
type Gate struct {
	Block     netip.Prefix // the devices' addresses
	Installed time.Time    // when root installed Borte
}

type adminPages struct {
	AdminConfig
	chain   *chainCheck
	party   passkey.Party // where passkeys are made and used: the name, at Origin
	looking chan struct{} // holds one value while Borte looks at an app's certificate
	answers appAnswerBook // how the apps answered that an admin had Borte ask
}

// AdminRoutes returns the admin page's routes: the pages' static files, the
// sign-in page, the gate's page and the API behind them. Only the admin
// listener serves them; the pages' listener never reads a session. They
// do not start without the ceiling.
func AdminRoutes(c AdminConfig) *http.ServeMux {
	if c.Ceiling == nil || c.Grants == nil || c.Windows == nil || c.Peers == nil || c.Passkeys == nil || c.InSet == nil || c.Revoked == nil || c.Added == nil || c.Enrol.Addrs == nil ||
		!c.Gate.Block.IsValid() || c.Gate.Installed.IsZero() || c.Signs == nil || c.Fresh == nil {
		panic("the admin pages need the ceiling, the grants' syncer, the windows, borte-netd's devices and what borted remembers of them, the passkey challenges, the admin-device set and the settings")
	}
	a := &adminPages{AdminConfig: c, chain: &chainCheck{}, looking: make(chan struct{}, 1)}
	a.Origin = cmp.Or(a.Origin, "https://"+a.Name)
	a.party = passkey.Party{Name: a.Name, Origin: a.Origin}
	mux := http.NewServeMux()
	for _, rt := range a.routes() {
		mux.HandleFunc(rt.pattern, rt.h)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		plain(w, http.StatusNotFound, "There is no page here.")
	})
	return mux
}

// access is who may use a route. The function that makes a route sets its
// access and wraps its handler in the checks that access needs, so the two
// cannot differ.
type access int

const (
	// open routes answer whoever the admin address lets in: the pages'
	// files, the sign-in page and signing in.
	open access = iota
	// page routes need a session from the device it began on, and send
	// the browser to the sign-in page without one.
	page
	// change routes need these pages' origin, JSON, a session from its
	// device and the session's CSRF token.
	change
	// asked routes are the unlock page's API, on the pages' listener: they
	// need these pages' origin and JSON, and no session, since a device is
	// its tunnel address.
	asked
)

// route is one of the admin pages' routes and who may use it.
type route struct {
	pattern string
	access  access
	h       http.HandlerFunc
}

// routes are every route of the admin pages but "no page here". The exit
// suite walks the same list, so a new route is tested as its access says.
func (a *adminPages) routes() []route {
	rs := []route{
		opened("GET /sign-in", keepingUp(a.signInPage)),
		opened("POST /api/sign-in", a.signIn),
		opened("POST /api/sign-in/passkey/begin", a.beginSignIn),
		opened("POST /api/sign-in/passkey", a.signInByPasskey),
		a.page("GET /{$}", a.reachPage),
		a.page("GET /gate", a.gate),
		a.page("GET /audit", a.auditLog),
		a.page("GET /audit/download", a.auditCopy),
		a.page("GET /people", a.peoplePage),
		a.page("GET /devices", a.devicesPage),
		a.page("GET "+whyPath, a.whyPage),
		a.page("GET /places", a.placesPage),
		a.change("POST /api/sign-out", a.signOut),
		a.change("POST /api/fresh", a.fresh),
		a.change("POST /api/unlock", a.unlockAgain),
		a.change("POST /api/everyone-out", a.everyoneOut),
		a.change("POST /api/people", a.addPerson),
		a.change("POST /api/people/change", a.changePerson),
		a.change("POST /api/people/remove", a.removePerson),
		a.change("POST /api/people/lock", a.lockPerson),
		a.change("POST /api/people/code/wait", a.endWait),
		a.change("POST /api/people/code/reset", a.resetCode),
		a.change("POST /api/people/passkey/remove", a.removePasskey),
		a.change("POST /api/people/code/show", a.showKey),
		a.change("POST /api/people/code/finish", a.finishKey),
		a.change("POST /api/people/code/setup", a.makeSetup),
		a.change("POST /api/groups", a.addGroup),
		a.change("POST /api/groups/change", a.changeGroup),
		a.change("POST /api/groups/remove", a.removeGroup),
		a.change("POST /api/devices", a.addDevice),
		a.change("POST /api/devices/assign", a.assignDevice),
		a.change("POST /api/devices/revoke", a.revokeDevice),
		a.change("POST /api/devices/end", a.endDevice),
		a.change("POST /api/devices/lock", a.lockDevice),
		a.change("POST /api/places", a.addPlace),
		a.change("POST /api/places/look", a.lookPlace),
		a.change("POST /api/places/look/again", a.lookAgain),
		a.change("POST /api/places/ask", a.askPlace),
		a.change("POST /api/places/trust", a.trustPlace),
		a.change("POST /api/places/remove", a.removePlace),
		a.change("POST /api/certificate/renew", a.renewNow),
		a.change("POST /api/certificate/places/renew", a.renewPlaces),
		a.change("POST /api/certificate/record", a.askRecord),
		a.change("POST /api/updates/look", a.lookNow),
		a.change("POST /api/updates/daily", a.lookDaily),
		a.change("POST /api/passkeys/add/begin", a.beginOwnAdd),
		a.change("POST /api/passkeys/add", a.addOwn),
		a.change("POST /api/passkeys/remove", a.removeOwn),
		a.change("POST /api/passkeys/use/begin", a.beginUse),
		a.change("POST /api/fresh/passkey", a.freshByPasskey),
		a.change("POST /api/unlock/passkey", a.unlockAgainByPasskey),
		a.change("POST /api/everyone-out/passkey", a.everyoneOutByPasskey),
	}
	for path, as := range assets {
		rs = append(rs, opened("GET "+path, as.ServeHTTP))
	}
	return rs
}

// opened is a route anyone the admin address lets in may use.
func opened(pattern string, h http.HandlerFunc) route {
	return route{pattern: pattern, access: open, h: h}
}

// page is a route that needs a session from the device it began on. A page
// keeps up with the gate (keepingUp).
func (a *adminPages) page(pattern string, next func(http.ResponseWriter, *http.Request, signedIn)) route {
	return route{pattern: pattern, access: page, h: keepingUp(func(w http.ResponseWriter, r *http.Request) {
		in, ok := a.session(r)
		if !ok {
			http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
			return
		}
		next(w, r, in)
	})}
}

// reply is every answer of the API: a sentence to show and the field it is
// about, where to go next, and when sign-in opens again.
type reply struct {
	Say        string `json:"say,omitempty"`
	Next       string `json:"next,omitempty"`
	Until      int64  `json:"until,omitempty"`
	FreshUntil int64  `json:"fresh_until,omitempty"`
	Fresh      bool   `json:"fresh,omitempty"` // the change needs a fresh code first
	Field      string `json:"field,omitempty"` // the form's field Say is about
	// Run is a command for root to run on the gate, after Say.
	Run string `json:"run,omitempty"`
	// Cert is the certificate an app shows, for the admin to decide on.
	Cert *certSays `json:"cert,omitempty"`
}

func answer(w http.ResponseWriter, status int, r reply) {
	b, _ := json.Marshal(r)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// Sentences the API answers with.
const (
	sayOrigin     = "Borte takes changes only from its own pages."
	sayRead       = "Borte could not read that request."
	sayNotAdmin   = "Only an admin device signs in here, and this device is not one."
	sayEnded      = "Your session has ended. Sign in again."
	sayCode       = "Type the six digits your app shows now."
	sayRecovery   = "A recovery code is twelve letters and digits, in three groups of four."
	sayWrongCode  = "That is not the code your app shows now. Each code works once."
	sayWrongSaved = "That is not one of your recovery codes, or it was used already."
	sayFailed     = "Borte could not do that. Try again."
)

// peer is the tunnel address a request came from.
func peer(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap().WithZone(""), true
}

// sameOrigin holds a change to ADR 0007's rule: the browser says the
// request came from these pages, its Origin is exactly theirs, and it is
// JSON, which a form on another page cannot send.
func (a *adminPages) sameOrigin(w http.ResponseWriter, r *http.Request) bool {
	return sameOrigin(w, r, a.Origin)
}

// sameOrigin holds a request to the API to ADR 0007's rule, for pages whose
// origin is that: the browser says it came from them, its Origin is
// exactly theirs, and it is JSON. A web place under the pages' name is
// same-site, so a same-site check would not be enough.
func sameOrigin(w http.ResponseWriter, r *http.Request, own string) bool {
	site, origin := r.Header.Values("Sec-Fetch-Site"), r.Header.Values("Origin")
	if len(site) != 1 || site[0] != "same-origin" || len(origin) != 1 || origin[0] != own {
		answer(w, http.StatusForbidden, reply{Say: sayOrigin})
		return false
	}
	if kind := r.Header.Values("Content-Type"); len(kind) != 1 || kind[0] != "application/json" {
		answer(w, http.StatusUnsupportedMediaType, reply{Say: sayRead})
		return false
	}
	return true
}

// object reads the request's body as one JSON object of strings, each key
// one of allowed, exactly as written and at most once. Anything else, even
// a key in another case, is refused.
func object(r *http.Request, allowed ...string) (map[string]string, bool) {
	f, ok := read(r, maxJSON, allowed, nil)
	return f.text, ok
}

// fields are a request's body as read reads it.
type fields struct {
	text  map[string]string
	lists map[string][]string
}

// read reads the request's body, at most limit bytes, as one JSON object:
// each key in text holds a string, each key in lists an array of strings,
// every key exactly as written and at most once. Anything else, even a key
// in another case, is refused.
func read(r *http.Request, limit int, text, lists []string) (fields, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil || len(body) > limit {
		return fields{}, false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return fields{}, false
	}
	out := fields{text: map[string]string{}, lists: map[string][]string{}}
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		if err != nil || !ok {
			return fields{}, false
		}
		_, twice := out.text[key]
		if _, again := out.lists[key]; twice || again {
			return fields{}, false
		}
		switch {
		case contains(text, key):
			v, err := d.Token()
			value, ok := v.(string)
			if err != nil || !ok {
				return fields{}, false
			}
			out.text[key] = value
		case contains(lists, key):
			if t, err := d.Token(); err != nil || t != json.Delim('[') {
				return fields{}, false
			}
			list := []string{}
			for d.More() {
				v, err := d.Token()
				value, ok := v.(string)
				if err != nil || !ok {
					return fields{}, false
				}
				list = append(list, value)
			}
			if t, err := d.Token(); err != nil || t != json.Delim(']') {
				return fields{}, false
			}
			out.lists[key] = list
		default:
			return fields{}, false
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return fields{}, false
	}
	if _, err := d.Token(); err != io.EOF {
		return fields{}, false
	}
	return out, true
}

func contains(list []string, s string) bool {
	for _, l := range list {
		if l == s {
			return true
		}
	}
	return false
}

// signedIn is a request's open session and its admin.
type signedIn struct {
	session.Session
	token string
	admin admins.Admin
}

// session finds the request's session. It must come from the device it
// began on, its admin must still have that device, and the device must
// still be in the admin-device set; otherwise it ends. A request no
// person asked for, such as a page's check of its state, leaves the
// session idle.
func (a *adminPages) session(r *http.Request) (signedIn, bool) {
	from, ok := peer(r)
	c, err := r.Cookie(SessionCookie)
	if !ok || err != nil {
		return signedIn{}, false
	}
	now := a.Now()
	find := a.Sessions.Find
	if !byPerson(r) {
		find = a.Sessions.Peek
	}
	s, err := find(c.Value, from, now)
	if errors.Is(err, session.ErrMoved) {
		a.moved(s, from, now)
		return signedIn{}, false
	}
	if err != nil {
		return signedIn{}, false
	}
	var ad admins.Admin
	err = a.Store.View(func(tx *bolt.Tx) error {
		var err error
		ad, err = admins.ByID(tx, s.Admin)
		return err
	})
	if err != nil || ad.Device != s.Device || ad.DeviceKey != s.Key || !a.InSet(s.Device, s.Key) {
		a.Sessions.End(c.Value)
		return signedIn{}, false
	}
	return signedIn{Session: s, token: c.Value, admin: ad}, true
}

// moved records a session that came from another address and so ended.
func (a *adminPages) moved(s session.Session, from netip.Addr, now time.Time) {
	err := a.Store.Update(func(tx *bolt.Tx) error {
		ad, err := admins.ByID(tx, s.Admin)
		if err != nil {
			return nil
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: ad.Name, Device: from, Action: "session-moved", Outcome: audit.Refused,
			Say: fmt.Sprintf("%s's session came from %s, not the device it began on, so it ended.", ad.Name, from)})
		return err
	})
	if err != nil {
		a.Log.Error("recording a session that moved", "why", err.Error())
	}
}

// change is an API call that needs a session: the origin checks, the
// session, and its CSRF token in a header.
func (a *adminPages) change(pattern string, next func(http.ResponseWriter, *http.Request, signedIn)) route {
	return route{pattern: pattern, access: change, h: func(w http.ResponseWriter, r *http.Request) {
		if !a.sameOrigin(w, r) {
			return
		}
		in, ok := a.session(r)
		if !ok {
			answer(w, http.StatusUnauthorized, reply{Say: sayEnded, Next: "/sign-in"})
			return
		}
		if sent := r.Header.Values(CSRFHeader); len(sent) != 1 || !in.CheckCSRF(sent[0]) {
			answer(w, http.StatusForbidden, reply{Say: sayOrigin})
			return
		}
		next(w, r, in)
	}}
}

// errNotAdmin is a device that is not an admin's admin device.
var errNotAdmin = errors.New("not an admin device")

// deviceAdmin is the admin whose admin device the request came from.
func (a *adminPages) deviceAdmin(tx *bolt.Tx, from netip.Addr) (admins.Admin, error) {
	ad, err := admins.ByDevice(tx, from)
	if errors.Is(err, admins.ErrNotFound) || err == nil && !a.InSet(from, ad.DeviceKey) {
		return admins.Admin{}, errNotAdmin
	}
	return ad, err
}

// ordinal is n written as "fifth" and so on, for the audit log.
func ordinal(n int) string {
	words := []string{"first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth", "tenth"}
	if n >= 1 && n <= len(words) {
		return words[n-1]
	}
	return strconv.Itoa(n) + "th"
}

// clock is a moment as the audit log says it.
func clock(t time.Time) string { return t.UTC().Format("2 Jan 2006 15:04 UTC") }

// The actions whose record says more than what was asked for, by words of
// their own: each is told outside the pages too ([ADR 0016]), and a notice
// goes by the word, never by the sentence, which holds names.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
const (
	signInRecovery = "sign-in-recovery" // an admin signed in with a recovery code
	signInClosed   = "sign-in-closed"   // a wrong try closed an admin's sign-in
	unlockClosed   = "unlock-closed"    // a wrong try closed a person's unlocking
	placeOutside   = "place-outside"    // a place outside the ceiling was asked for
)

// prove checks a typed code in one transaction with its audit record. A
// refusal before any code is tried writes nothing.
func (a *adminPages) prove(from netip.Addr, use admins.Use, p admins.Proof, action string, ok func(admins.Admin, admins.Attempt) string) (admins.Admin, admins.Attempt, error) {
	now := a.Now()
	var ad admins.Admin
	var at admins.Attempt
	var refused error
	err := a.Store.Update(func(tx *bolt.Tx) error {
		var err error
		if ad, err = a.deviceAdmin(tx, from); err != nil {
			return err
		}
		at, err = admins.Prove(tx, a.Keys, ad.ID, use, p, now)
		if errors.Is(err, admins.ErrWait) || errors.Is(err, admins.ErrInput) {
			refused = err
			return nil
		}
		if err != nil {
			return err
		}
		r := audit.Record{Time: now.Unix(), Actor: ad.Name, Device: from, Action: action, Outcome: audit.Done, Say: ok(ad, at)}
		switch {
		case !at.OK:
			r.Outcome = audit.Refused
			r.Say = stop("A wrong code for " + ad.Name)
			if at.Closed {
				r.Action = signInClosed
				r.Say = fmt.Sprintf("A wrong code for %s, the %s in a row, so their sign-in is closed until %s.", ad.Name, ordinal(at.Wrong), clock(at.Wait))
			}
		case at.ByRecovery:
			r.Action = signInRecovery
		}
		_, err = audit.Append(tx, r)
		return err
	})
	if err == nil {
		err = refused
	}
	return ad, at, err
}

// refuse answers a code that was not taken.
func (a *adminPages) refuse(w http.ResponseWriter, at admins.Attempt, err error, recovery bool) {
	switch {
	case errors.Is(err, errNotAdmin):
		answer(w, http.StatusForbidden, reply{Say: sayNotAdmin})
	case errors.Is(err, admins.ErrInput) && recovery:
		answer(w, http.StatusBadRequest, reply{Say: sayRecovery})
	case errors.Is(err, admins.ErrInput):
		answer(w, http.StatusBadRequest, reply{Say: sayCode})
	case errors.Is(err, admins.ErrWait) || err == nil && at.Closed:
		wait := max(at.Wait.Unix()-a.Now().Unix(), 1)
		w.Header().Set("Retry-After", strconv.FormatInt(wait, 10))
		answer(w, http.StatusTooManyRequests, reply{Say: "Too many wrong tries in a row, so sign-in is closed until " + clock(at.Wait) + ".", Until: at.Wait.Unix()})
	case err == nil && recovery:
		answer(w, http.StatusUnauthorized, reply{Say: sayWrongSaved})
	case err == nil:
		answer(w, http.StatusUnauthorized, reply{Say: sayWrongCode})
	default:
		a.Log.Error("checking a code", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// signIn takes a code from the sign-in key or a recovery code, from an
// admin's own admin device, and opens a session.
func (a *adminPages) signIn(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(w, r) {
		return
	}
	body, ok := object(r, "code", "recovery")
	from, known := peer(r)
	if !ok || !known {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	p := admins.Proof{Code: body["code"], Recovery: body["recovery"]}
	_, recovery := body["recovery"]
	ad, at, err := a.prove(from, admins.SignIn, p, "sign-in", func(ad admins.Admin, at admins.Attempt) string {
		if at.ByRecovery {
			return fmt.Sprintf("%s signed in with a recovery code; %d are left.", ad.Name, at.RecoveryLeft)
		}
		return fmt.Sprintf("%s signed in.", ad.Name)
	})
	if err != nil || !at.OK {
		a.refuse(w, at, err, recovery)
		return
	}
	how := "signing in"
	if at.ByRecovery {
		how = "signing in with a recovery code"
	}
	a.startSession(w, r, ad, from, !at.ByRecovery, how)
}

// startSession opens a session for an admin who proved it is them on their
// admin device, fresh unless a recovery code proved it, sets its cookie,
// and unlocks the device, saying how.
func (a *adminPages) startSession(w http.ResponseWriter, r *http.Request, ad admins.Admin, from netip.Addr, fresh bool, how string) {
	token, _, err := a.Sessions.Start(ad.ID, from, ad.DeviceKey, a.Now(), fresh)
	if err != nil {
		a.Log.Error("starting a session", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(session.Total.Seconds())})
	a.unlockOwn(r.Context(), ad, from, how)
	answer(w, http.StatusOK, reply{Next: "/"})
}

// unlockOwn opens the window of the device an admin signed in on, when it
// is a person's and reaches a place that needs a code (ADR 0010). The
// sign-in proved the admin's code on that device, bound to its address and
// key, and a signed-in admin could keep every place always open anyway, so a
// second code would add nothing. A window that does not open leaves the
// sign-in as it is.
func (a *adminPages) unlockOwn(ctx context.Context, ad admins.Admin, from netip.Addr, how string) {
	var own string
	if err := a.Store.View(func(tx *bolt.Tx) error {
		all, err := people.Devices(tx)
		for _, d := range all {
			if d.Addr == from && d.Key == ad.DeviceKey {
				own = d.ID
			}
		}
		return err
	}); err != nil || own == "" {
		return
	}
	if _, err := a.Windows.Open(ctx, own, window.Who{Name: ad.Name, From: from}, how, nil); err != nil && !errors.Is(err, window.ErrNothing) {
		a.Log.Warn("signing in did not unlock the admin's own device", "device", from.String(), "why", err.Error())
	}
}

// signOut ends the session. It takes an empty object, as every change
// takes only its own fields.
func (a *adminPages) signOut(w http.ResponseWriter, r *http.Request, in signedIn) {
	if _, ok := object(r); !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	a.Sessions.End(in.token)
	now := a.Now()
	if err := a.Store.Update(func(tx *bolt.Tx) error {
		_, err := audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "sign-out",
			Outcome: audit.Done, Say: in.admin.Name + " signed out."})
		return err
	}); err != nil {
		a.Log.Error("recording a sign-out", "why", err.Error())
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	answer(w, http.StatusOK, reply{Next: "/sign-in"})
}

// unlockAgain opens the admin's own device for its person's window from
// now, with a code from the sign-in key typed on these pages (ADR 0010). It
// opens only the device the session is on, by its address and key. The
// code is proved as a fresh code is, so a wrong one counts and closes
// signing in by the admins' rule, and one taken makes the session fresh
// too. A device with nothing to unlock is refused before the code is tried.
func (a *adminPages) unlockAgain(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "code")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	own, ok := a.ownToUnlock(w, in)
	if !ok {
		return
	}
	_, at, err := a.prove(in.Device, admins.Confirm, admins.Proof{Code: body["code"]}, "fresh-code", func(ad admins.Admin, _ admins.Attempt) string {
		return ad.Name + " typed a fresh code."
	})
	if err != nil || !at.OK {
		a.refuse(w, at, err, false)
		return
	}
	a.openOwn(w, r, in, own, "typing a code on the admin pages")
}

// ownToUnlock finds the device the session is on, to unlock again. With
// none, or nothing on it to unlock, it answers so and returns false.
func (a *adminPages) ownToUnlock(w http.ResponseWriter, in signedIn) (people.Device, bool) {
	var own people.Device
	var has bool
	if err := a.Store.View(func(tx *bolt.Tx) error {
		own, _, has = a.ownDevice(tx, in, a.Now())
		return nil
	}); err != nil {
		a.Log.Error("finding an admin's own device", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
		return people.Device{}, false
	}
	if !has {
		answer(w, http.StatusConflict, reply{Say: sayNothingToUnlock})
		return people.Device{}, false
	}
	return own, true
}

// openOwn makes the session fresh, once its admin proved it is them, and
// opens own's window from now, saying how.
func (a *adminPages) openOwn(w http.ResponseWriter, r *http.Request, in signedIn, own people.Device, how string) {
	now := a.Now()
	a.Sessions.Refresh(in.token, now)
	switch _, err := a.Windows.Open(r.Context(), own.ID, window.Who{Name: in.admin.Name, From: in.Device}, how, nil); {
	case err == nil:
		answer(w, http.StatusOK, reply{FreshUntil: now.Add(session.FreshFor).Unix()})
	case errors.Is(err, window.ErrNothing):
		answer(w, http.StatusConflict, reply{Say: sayNothingToUnlock})
	case errors.Is(err, window.ErrNoDevice):
		answer(w, http.StatusNotFound, reply{Say: sayDeviceGone})
	case errors.Is(err, window.ErrUnreached):
		answer(w, http.StatusServiceUnavailable, reply{Say: sayNetd})
	case errors.Is(err, window.ErrNetd):
		answer(w, http.StatusBadGateway, reply{Say: sayNetdRefused})
	default:
		a.Log.Error("unlocking an admin's own device", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// fresh takes a code from the sign-in key and makes the session fresh for
// ten minutes: the fresh factor that changes which need one ask for.
func (a *adminPages) fresh(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "code")
	if !ok {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	_, at, err := a.prove(in.Device, admins.Confirm, admins.Proof{Code: body["code"]}, "fresh-code", func(ad admins.Admin, _ admins.Attempt) string {
		return ad.Name + " typed a fresh code."
	})
	if err != nil || !at.OK {
		a.refuse(w, at, err, false)
		return
	}
	now := a.Now()
	a.Sessions.Refresh(in.token, now)
	answer(w, http.StatusOK, reply{FreshUntil: now.Add(session.FreshFor).Unix()})
}
