package pages

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/places"
)

const (
	sayLooking  = "Borte is looking at another app's certificate. Try again in a moment."
	sayTrust    = "Look at the certificate the app shows, and tick \"Trust this certificate\" if it is the app's own."
	sayPublic   = "The app shows a public certificate. Check that its name is the app's, then add the place."
	sayAnother  = "The app shows another certificate now. Look at this one before you trust it."
	sayPlainApp = "Type the app's https:// address, as https://10.20.1.88."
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

// lookAt has Borte look at the certificate of app, which the ceiling covers,
// under the place's whole name. One look runs at a time, so that no session
// can make Borte knock on many doors at once, and another waits its turn for
// as long as a look may take. When there is no certificate to show, it
// answers the request itself and returns false.
func (a *adminPages) lookAt(w http.ResponseWriter, r *http.Request, app places.App, name string) (appcert.Cert, bool) {
	turn, cancel := context.WithTimeout(r.Context(), appcert.Wait)
	defer cancel()
	select {
	case a.looking <- struct{}{}:
		defer func() { <-a.looking }()
	case <-turn.Done():
		answer(w, http.StatusTooManyRequests, reply{Say: sayLooking, Field: "app"})
		return appcert.Cert{}, false
	}
	c, err := a.Look(r.Context(), app.At, name)
	switch {
	case err == nil && c.Valid():
		return c, true
	case errors.Is(err, appcert.ErrNoAnswer):
		answer(w, http.StatusBadGateway, reply{Say: "Nothing answers at " + app.String() + ". Check the address, and that the app is running.", Field: "app"})
	case errors.Is(err, appcert.ErrNotHTTPS):
		answer(w, http.StatusBadGateway, reply{Say: "What answers at " + app.String() + " does not speak HTTPS as browsers do today. If the app is a plain one, type http://.", Field: "app"})
	default:
		a.Log.Error("looking at an app's certificate", "why", fmt.Sprint(err))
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
		answer(w, http.StatusForbidden, reply{Say: web.App.Outside(a.Ceiling), Field: "app"})
	default:
		if c, ok := a.lookAt(w, r, web.App, web.Label+"."+a.Name); ok {
			answer(w, http.StatusOK, reply{Cert: saysOf(c, a.Now())})
		}
	}
}

// hold looks at an https:// app's certificate again and holds web to it when
// it is the one the admin took, by its ID. Otherwise it answers with the
// certificate shown now and returns false: nothing is added unseen.
func (a *adminPages) hold(w http.ResponseWriter, r *http.Request, web *places.Web, taken string, now time.Time) bool {
	c, ok := a.lookAt(w, r, web.App, web.Label+"."+a.Name)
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
