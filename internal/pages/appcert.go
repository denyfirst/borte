package pages

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/places"
	"github.com/denyfirst/borte/internal/store"
)

const (
	sayLooking  = "Borte is looking at another app's certificate. Try again in a moment."
	sayTrust    = "Look at the certificate the app shows, and tick \"Trust this certificate\" if it is the app's own."
	sayPublic   = "The app shows a public certificate. Check that its name is the app's, then add the place."
	sayAnother  = "The app shows another certificate now. Look at this one before you trust it."
	sayPlainApp = "Type the app's https:// address, as https://10.20.1.88."
	sayBack     = "The app shows the certificate you trust again."
	sayOpens    = "Borte opens that place already."
	// sayNotOpened answers a question to the app of a place Borte does not
	// open: it stopped, or devices reach it themselves.
	sayNotOpened = "Borte does not open that place now. The Places page says why."
)

// certSays is the certificate an app shows as the add form shows it, before
// the admin decides.
type certSays struct {
	ID     string `json:"id"` // what the form sends back once the admin took it
	Public bool   `json:"public"`
	For    string `json:"for,omitempty"`
	By     string `json:"by,omitempty"` // "" when it made itself
	Until  string `json:"until,omitempty"`
	Ended  bool   `json:"ended,omitempty"`
}

func saysOf(c appcert.Cert, now time.Time) *certSays {
	if c.Public() {
		return &certSays{ID: c.ID(), Public: true, For: c.Name}
	}
	return &certSays{ID: c.ID(), For: c.For, By: c.By, Until: time.Unix(c.Until, 0).UTC().Format(time.RFC3339), Ended: c.Until <= now.Unix()}
}

var (
	// errLooking is a look that waited its turn in vain.
	errLooking = errors.New("another look is running")
	errCert    = errors.New("borte-proxy answered with no certificate a look returns")
)

// look has Borte look at the certificate of web's app, which the ceiling
// covers, under the place's whole name. One look runs at a time, so that no session
// can make Borte knock on many doors at once, and another waits its turn for
// as long as a look may take; then it returns errLooking.
func (a *adminPages) look(ctx context.Context, web places.Web) (appcert.Cert, error) {
	turn, cancel := context.WithTimeout(ctx, appcert.Wait)
	defer cancel()
	select {
	case a.looking <- struct{}{}:
		defer func() { <-a.looking }()
	case <-turn.Done():
		return appcert.Cert{}, errLooking
	}
	c, err := a.Look(ctx, web.App.At, web.Label+"."+a.Name)
	if err == nil && !c.Valid() {
		err = errCert
	}
	return c, err
}

// lookAt looks at web's app for a request. When there is no certificate to
// show, it answers the request itself and returns false.
func (a *adminPages) lookAt(w http.ResponseWriter, r *http.Request, web places.Web) (appcert.Cert, bool) {
	app := web.App
	c, err := a.look(r.Context(), web)
	switch {
	case err == nil:
		return c, true
	case errors.Is(err, errLooking):
		answer(w, http.StatusTooManyRequests, reply{Say: sayLooking, Field: "app"})
	case errors.Is(err, appcert.ErrNoAnswer):
		answer(w, http.StatusBadGateway, reply{Say: "Nothing answers at " + app.String() + ". Check the address, and that the app is running.", Field: "app"})
	case errors.Is(err, appcert.ErrNotHTTPS):
		say := "What answers at " + app.String() + " does not speak HTTPS as browsers do today."
		if web.Trusted == 0 { // it is being added
			say += " If the app is a plain one, type http://."
		}
		answer(w, http.StatusBadGateway, reply{Say: say, Field: "app"})
	default:
		a.Log.Error("looking at an app's certificate", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
	return appcert.Cert{}, false
}

// lookPlace shows the certificate an https:// app shows, for the add form,
// and changes nothing. An address outside the ceiling is refused before
// Borte connects to it.
func (a *adminPages) lookPlace(w http.ResponseWriter, r *http.Request, _ signedIn) {
	body, ok := object(r, "label", "app")
	if !ok || a.Look == nil || !validTyped(body["label"]) || !validTyped(body["app"]) {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	web, ok := a.webTyped(w, body)
	switch {
	case !ok:
	case !web.App.TLS:
		answer(w, http.StatusBadRequest, reply{Say: sayPlainApp, Field: "app"})
	case web.App.Outside(a.Ceiling) != "":
		answer(w, http.StatusForbidden, reply{Say: web.App.Outside(a.Ceiling) + places.IfNeeded, Run: web.App.Widen(a.Ceiling), Field: "app"})
	default:
		if c, ok := a.lookAt(w, r, web); ok {
			answer(w, http.StatusOK, reply{Cert: saysOf(c, a.Now())})
		}
	}
}

// hold looks at an https:// app's certificate again and holds web to it when
// it is the one the admin took, by its ID. Otherwise it answers with the
// certificate shown now and returns false: nothing is added unseen.
func (a *adminPages) hold(w http.ResponseWriter, r *http.Request, web *places.Web, taken string, now time.Time) bool {
	c, ok := a.lookAt(w, r, *web)
	if !ok {
		return false
	}
	if c.ID() == taken {
		web.Cert, web.Trusted = c, now.Unix()
		return true
	}
	say := sayAnother
	if taken == "" {
		say = sayTrust
		if c.Public() {
			say = sayPublic
		}
	}
	answer(w, http.StatusConflict, reply{Say: say, Field: "cert", Cert: saysOf(c, now)})
	return false
}

// trustSays is how the audit log says what Borte holds a web place's app to.
func trustSays(admin string, p places.Place) string {
	if c := p.Web.Cert; c.Public() {
		return admin + " lets Borte open " + p.Name + " while it shows a public certificate for " + c.Name + "."
	}
	return admin + " trusted the certificate " + p.Name + " shows, SHA-256 " + p.Web.Cert.Fingerprint() + "."
}

// changedCert is a stopped place's two certificates as its card holds them
// for the dialog: the one an admin trusted, and the one the app showed
// instead, each since when.
type changedCert struct {
	Held    *certSays `json:"held"`
	Trusted string    `json:"trusted"`
	Shown   *certSays `json:"shown"`
	Stopped string    `json:"stopped"`
}

// changedOf is web's changedCert as JSON, for a stopped place.
func changedOf(web places.Web, now time.Time) (string, error) {
	b, err := json.Marshal(changedCert{Held: saysOf(web.Cert, now), Trusted: time.Unix(web.Trusted, 0).UTC().Format(time.RFC3339),
		Shown: saysOf(web.Shown, now), Stopped: time.Unix(web.Stopped, 0).UTC().Format(time.RFC3339)})
	return string(b), err
}

// StopPlace keeps that Borte stopped opening the web place with that ID,
// whose app showed shown instead of the certificate it is held to, and
// records it. A report that stops nothing is no error: the place may be
// gone, stopped already, or held to shown by now.
//
// It only keeps and shows the stop. borte-proxy checks the certificate on
// every connection to an app, so it opens none under another one, whether
// or not its report has come.
func StopPlace(db *store.Store, id string, shown appcert.Cert, now time.Time) error {
	err := db.Update(func(tx *bolt.Tx) error {
		p, stopped, err := places.Stop(tx, id, shown, now)
		if err != nil || !stopped {
			return err
		}
		say := "SHA-256 " + shown.Fingerprint()
		if shown.Public() {
			say = "a public one for " + shown.Name
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: "Borte", Action: "place-stop", Outcome: audit.Done,
			Say: "Borte stopped opening " + p.Name + ": its app showed another certificate, " + say + "."})
		return err
	})
	if errors.Is(err, places.ErrNotFound) {
		return nil
	}
	return err
}

// webPlace reads the web place a request names by its ID: one Borte stopped
// opening, or one it opens. What is not one, or is outside the ceiling by
// now, it answers itself and returns false: Borte looks at no app it would
// not open.
func (a *adminPages) webPlace(w http.ResponseWriter, id string, stopped bool) (places.Place, bool) {
	var p places.Place
	err := a.Store.View(func(tx *bolt.Tx) error {
		var err error
		p, err = places.ByID(tx, id)
		return err
	})
	switch {
	case errors.Is(err, places.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayGone})
	case err != nil:
		a.Log.Error("reading a place", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	case p.Web == nil || (p.Web.Stopped != 0) != stopped:
		say := sayOpens
		if !stopped {
			say = sayNotOpened
		}
		answer(w, http.StatusConflict, reply{Say: say})
	case p.Outside(a.Ceiling) != "":
		answer(w, http.StatusForbidden, reply{Say: p.Outside(a.Ceiling) + "."})
	default:
		return p, true
	}
	return places.Place{}, false
}

// lookAgain shows the certificate a stopped place's app shows now, for the
// admin to decide on, and changes nothing.
func (a *adminPages) lookAgain(w http.ResponseWriter, r *http.Request, _ signedIn) {
	body, ok := object(r, "id")
	if !ok || a.Look == nil {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	p, ok := a.webPlace(w, body["id"], true)
	if !ok {
		return
	}
	if c, ok := a.lookAt(w, r, *p.Web); ok {
		answer(w, http.StatusOK, reply{Cert: saysOf(c, a.Now())})
	}
}

// trustPlace has Borte open a stopped place again, held to the certificate
// the admin took, by its ID. It asks for a fresh code, then looks at the app
// once more: when the app shows another certificate by then, it answers with
// that one and the place stays stopped.
func (a *adminPages) trustPlace(w http.ResponseWriter, r *http.Request, in signedIn) {
	body, ok := object(r, "id", "cert")
	if !ok || a.Look == nil || !validTyped(body["cert"]) {
		answer(w, http.StatusBadRequest, reply{Say: sayRead})
		return
	}
	now := a.Now()
	p, ok := a.webPlace(w, body["id"], true)
	if !ok || !codeFresh(w, in, "Opening "+p.Name+" again", now) {
		return
	}
	c, ok := a.lookAt(w, r, *p.Web)
	if !ok {
		return
	}
	if c.ID() != body["cert"] {
		say := sayAnother
		if c.ID() == p.Web.Cert.ID() {
			say = sayBack
		}
		answer(w, http.StatusConflict, reply{Say: say, Cert: saysOf(c, now)})
		return
	}
	err := a.Store.Update(func(tx *bolt.Tx) error {
		p, anew, err := places.Trust(tx, p.ID, c, now)
		if err != nil {
			return err
		}
		say := trustSays(in.admin.Name, p) + " Borte opens it again."
		if !anew {
			say = in.admin.Name + " had Borte open " + p.Name + " again: its app shows the certificate trusted before."
		}
		_, err = audit.Append(tx, audit.Record{Time: now.Unix(), Actor: in.admin.Name, Device: in.Device, Action: "place-trust", Outcome: audit.Done, Say: say})
		return err
	})
	switch {
	case err == nil:
		answer(w, http.StatusOK, reply{Next: "/places"})
	case errors.Is(err, places.ErrNotFound):
		answer(w, http.StatusNotFound, reply{Say: sayGone})
	case errors.Is(err, places.ErrNotStopped):
		answer(w, http.StatusConflict, reply{Say: sayOpens})
	default:
		a.Log.Error("opening a place again", "why", err.Error())
		answer(w, http.StatusInternalServerError, reply{Say: sayFailed})
	}
}

// webTyped reads a web place's name in the browser and its app's address as
// an admin typed them. What cannot be one it answers itself, with a sentence
// for the field it is about, and returns false.
func (a *adminPages) webTyped(w http.ResponseWriter, body map[string]string) (places.Web, bool) {
	label, err := places.ParseLabel(body["label"])
	if err != nil {
		answer(w, http.StatusBadRequest, reply{Say: places.Say(err), Field: "label"})
		return places.Web{}, false
	}
	if !hostname.Valid(label + "." + a.Name) {
		answer(w, http.StatusBadRequest, reply{Say: sayLongName, Field: "label"})
		return places.Web{}, false
	}
	app, err := places.ParseApp(body["app"])
	if err != nil {
		answer(w, http.StatusBadRequest, reply{Say: places.Say(err), Field: "app"})
		return places.Web{}, false
	}
	return places.Web{Label: label, App: app}, true
}
