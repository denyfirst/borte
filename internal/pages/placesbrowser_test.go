package pages

import (
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
)

// TestBrowserAPlacesIconFollowsItsAddressUntilPicked: in the add form, on a
// laptop and on a phone, the icon chosen follows Borte's guess for the
// address as it is typed. Once the admin picks one, it stays whatever is
// typed after, and it is the icon Borte keeps.
func TestBrowserAPlacesIconFollowsItsAddressUntilPicked(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l := newLab(t)
		b := browse(t, l, nil)
		p := b.open(br, t, b.admin, s, false)
		p.visit("/sign-in")
		var code string
		b.at(func() { code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/places")
		chosen := func() string {
			return p.text(`document.querySelector("form[data-add-place] input[name=icon]:checked")?.value`, true)
		}
		if got := chosen(); got != "i-places" {
			t.Fatalf("%dpx: before an address, %s", s.width, got)
		}
		where := "form[data-add-place] input[name=where]"
		for _, step := range []struct{ typed, want string }{
			{"10.20.1.30:22", "i-terminal"},
			{"10.20.1.80:443, 80", "i-globe"},
			{"10.20.0.53:53/udp", "i-places"},
			{"10.20.1.20:445", "i-folder"},
			{"10.20.1.20:389", "i-places"},
			{"10.20.1.20", "i-places"},
			{"10.20.1.40:631", "i-printer"},
		} {
			p.fill(where, 0, step.typed)
			if got := chosen(); got != step.want {
				t.Errorf("%dpx: %s chose %s, want %s", s.width, step.typed, got, step.want)
			}
		}
		p.click(`form[data-add-place] label[title="Database"]`)
		p.fill(where, 0, "10.20.1.30:22")
		if got := chosen(); got != "i-database" {
			t.Fatalf("%dpx: the icon picked became %s", s.width, got)
		}
		p.fill("form[data-add-place] input[name=name]", 0, "Records")
		p.click("form[data-add-place] button[type=submit]")
		b.audited("Leyla Aliyeva added the place Records, at 10.20.1.30 · TCP 22.")
		b.at(func() {
			if all := l.places(); len(all) != 1 || all[0].Icon != "i-database" {
				t.Errorf("%dpx: kept %+v", s.width, all)
			}
		})
		p.at("/places")
		p.waitFor(`document.querySelector(".place-card .place-icon use")?.getAttribute("href").endsWith("#i-database")`, "the card with the icon picked")
		p.calm()
	}
}

// TestBrowserAWebPlaceIsAddedFromItsForm: in the add form, on a laptop and
// on a phone, "Borte opens it" asks for the name in the browser and the
// app's address, and "Direct" for where the place is. The name in the
// browser follows the name people will see until the admin types one, the
// globe is Borte's guess, one sentence says what will happen once both are
// typed, a refusal is said under its own field, and what is sent is kept.
func TestBrowserAWebPlaceIsAddedFromItsForm(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l, _ := webLab(t)
		b := browse(t, l, nil)
		p := b.open(br, t, b.admin, s, false)
		p.visit("/sign-in")
		var code string
		b.at(func() { code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/places")
		const form = "form[data-add-place] "
		field := func(name string) string { return form + `input[name="` + name + `"]` }
		read := func(js string) string { t.Helper(); return p.text(js, true) }
		// shown lists what the form shows of each kind of place.
		shown := func() string {
			t.Helper()
			return read(`[...document.querySelectorAll("form[data-add-place] input")].filter((i) => ["label", "app", "where"].includes(i.name) && i.offsetParent).map((i) => i.name).join(" ")`)
		}
		icon := func() string {
			t.Helper()
			return read(`document.querySelector("form[data-add-place] input[name=icon]:checked").value`)
		}
		value := func(name string) string {
			t.Helper()
			return read(`document.querySelector('form[data-add-place] input[name="` + name + `"]').value`)
		}
		says := func() string {
			t.Helper()
			return read(`(() => { const s = document.querySelector("[data-web-say]"); return s.hidden ? "nothing" : s.innerText.trim(); })()`)
		}
		if got := shown() + " " + icon() + " " + says(); got != "label app i-globe nothing" {
			t.Fatalf("%dpx: at first, %s", s.width, got)
		}
		// Direct asks for an address, and its guess follows it; back, the globe.
		p.click(form + `.choice label:nth-child(2)`)
		p.fill(field("where"), 0, "10.20.1.30:22")
		if got := shown() + " " + icon(); got != "where i-terminal" {
			t.Fatalf("%dpx: direct, %s", s.width, got)
		}
		p.click(form + `.choice label:nth-child(1)`)
		if got := shown() + " " + icon(); got != "label app i-globe" {
			t.Fatalf("%dpx: back to a web place, %s", s.width, got)
		}
		for typed, want := range map[string]string{
			"Help desk": "help-desk", "Nəzarət & Işıq Şöbəsi": "nezaret-isiq-sobesi", "  Wiki (2) ": "wiki-2", "Вики": "", "Straße 7": "strasse-7",
			"A name that is far longer than forty letters": "a-name-that-is-far-longer-than-forty-let",
		} {
			p.fill(field("name"), 0, typed)
			if got := value("label"); got != want {
				t.Errorf("%dpx: %q suggests %q, want %q", s.width, typed, got, want)
			}
		}
		// Once typed, the name in the browser stays.
		p.fill(field("label"), 0, "Erp")
		p.fill(field("name"), 0, "Accounting")
		if got := value("label"); got != "Erp" {
			t.Fatalf("%dpx: the name typed became %q", s.width, got)
		}
		p.fill(field("app"), 0, "http://10.20.1.85:8069")
		host := read(`location.hostname`)
		if got, want := says(), "People open https://erp."+host+". Borte reaches http://10.20.1.85:8069 for them; their devices never do."; got != want {
			t.Fatalf("%dpx: says %q, want %q", s.width, got, want)
		}
		// The ceiling refuses that port, under the app's own field.
		p.click(form + `button[type=submit]`)
		p.waitFor(`document.querySelector("#p-app-say").innerText.includes("not 8069")`, "the refusal under the app's address")
		if got := read(`String(document.activeElement.name) + document.querySelectorAll("form[data-add-place] .is-bad").length`); got != "app1" {
			t.Fatalf("%dpx: the refusal marks %s", s.width, got)
		}
		// Root's command stands on a line of its own there, and goes with it.
		const run = `(() => { const r = document.querySelector("#p-app-run"); return (r.hidden ? "hidden" : "") + r.textContent; })()`
		if got := read(run); got != `sudo borte ceiling --add "10.20.1.85 tcp 8069"` {
			t.Fatalf("%dpx: root's command is %q", s.width, got)
		}
		if got := read(`String(document.documentElement.scrollWidth - document.documentElement.clientWidth)`); got != "0" {
			t.Errorf("%dpx: with root's command, the page scrolls sideways by %s", s.width, got)
		}
		p.waitFor(`document.querySelector("[data-web-say]").hidden`, "the sentence gone while the place is refused")
		// A name with a dot is refused under its own, which its whole field marks.
		p.fill(field("app"), 0, "http://10.20.1.85/")
		if got := read(run); got != "hidden" {
			t.Fatalf("%dpx: root's command after another address: %q", s.width, got)
		}
		p.fill(field("label"), 0, "erp.old")
		p.click(form + `button[type=submit]`)
		p.waitFor(`!document.querySelector("#p-label-say").hidden && document.querySelector(".suffixed").matches(".is-bad")`, "the refusal under the name in the browser")
		p.fill(field("label"), 0, "ERP")
		if got := says(); !strings.HasPrefix(got, "People open https://erp.") {
			t.Fatalf("%dpx: after a change, says %q", s.width, got)
		}
		if got := read(`String(document.querySelectorAll("form[data-add-place] .is-bad").length)`); got != "0" {
			t.Fatalf("%dpx: typing again leaves %s fields marked", s.width, got)
		}
		p.click(form + `button[type=submit]`)
		b.audited("Leyla Aliyeva added the web place Accounting, named erp in the browser, from http://10.20.1.85.")
		p.at("/places")
		p.waitFor(`document.querySelector(".place-card .how-where.web a")?.getAttribute("href") === "https://erp." + location.hostname`, "the card with the web place's link")
		if got := read(`String(document.documentElement.scrollWidth - document.documentElement.clientWidth)`); got != "0" {
			t.Errorf("%dpx: the page scrolls sideways by %s", s.width, got)
		}
		p.calm()
	}
}

// TestBrowserAnAppsCertificateIsTakenInTheForm: in the add form, on a laptop
// and on a phone, an HTTPS app's certificate is looked at once its address
// is typed. Its own waits for "Trust this certificate", which starts
// unticked and goes when the address changes; a public one is shown by its
// name. Pressing the button too early shows the certificate and adds
// nothing.
func TestBrowserAnAppsCertificateIsTakenInTheForm(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l, _ := webLab(t)
		b := browse(t, l, nil)
		p := b.open(br, t, b.admin, s, false)
		p.visit("/sign-in")
		var code string
		b.at(func() { code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/places")
		const form = "form[data-add-place] "
		field := func(name string) string { return form + `input[name="` + name + `"]` }
		read := func(js string) string { t.Helper(); return p.text(js, true) }
		// shows says which certificate is on the form, and whether it is ticked.
		const shows = `(() => {
			const seen = (s) => !document.querySelector(s).hidden;
			return [seen("[data-cert-own]") && "own", seen("[data-cert-public]") && "public", seen("[data-web-say]") && "sentence",
				document.querySelector("input[name=trust]").checked && "ticked"].filter(Boolean).join(" ");
		})()`
		if got := read(shows); got != "" {
			t.Fatalf("%dpx: at first, %q", s.width, got)
		}
		p.fill(field("name"), 0, "Monitoring")
		p.fill(field("app"), 0, "https://10.20.1.95")
		p.click(form + `button[type=submit]`)
		p.waitFor(shows+` === "own sentence"`, "the app's own certificate, unticked")
		facts := read(`[...document.querySelectorAll("[data-cert-own] dd")].map((d) => d.textContent).join("|")`)
		if !strings.HasPrefix(facts, "monitoring.office.lan|Itself|") || !strings.HasSuffix(facts, "|"+ownCert.Fingerprint()) {
			t.Fatalf("%dpx: the form says %q", s.width, facts)
		}
		// Unticked, it is not added, and the form says what to do.
		p.waitFor(`!document.querySelector("form[data-add-place] button[type=submit]").disabled`, "the button back")
		p.click(form + `button[type=submit]`)
		p.waitFor(`!document.querySelector('[data-say-for="cert"]').hidden`, "the reason under the certificate")
		p.click(form + `.trust .tag`)
		if got := read(shows) + read(`String(document.querySelector('[data-say-for="cert"]').hidden)`); got != "own sentence tickedtrue" {
			t.Fatalf("%dpx: ticked, %q", s.width, got)
		}
		// Another address takes the certificate and its tick away.
		p.fill(field("app"), 0, "https://10.20.1.96")
		if got := read(shows); got != "" && got != "public sentence" {
			t.Fatalf("%dpx: after the address changed, %q", s.width, got)
		}
		p.click(field("name"))
		p.waitFor(shows+` === "public sentence"`, "the public certificate")
		if got := read(`document.querySelector("[data-cert-public] b").textContent`); got != "wiki.example.com" {
			t.Fatalf("%dpx: the public certificate is for %q", s.width, got)
		}
		p.fill(field("app"), 0, "https://10.20.1.95")
		p.click(field("name"))
		p.waitFor(shows+` === "own sentence"`, "the app's own certificate again, unticked")
		p.click(form + `.trust .tag`)
		p.click(form + `button[type=submit]`)
		b.audited("Leyla Aliyeva trusted the certificate Monitoring shows, SHA-256 " + ownCert.Fingerprint() + ".")
		p.at("/places")
		p.waitFor(`document.querySelector(".place-card .check")?.textContent.includes("Its own certificate, trusted on")`, "the card with its certificate")
		if got := read(`String(document.documentElement.scrollWidth - document.documentElement.clientWidth)`); got != "0" {
			t.Errorf("%dpx: the page scrolls sideways by %s", s.width, got)
		}
		p.calm()
	}
}

// TestBrowserAStoppedPlaceIsDecidedInItsDialog: on a laptop and on a phone,
// "Look at it" on a stopped place's card shows the certificate trusted and
// the one shown instead, then what the app shows now. Only that can be
// trusted, after a fresh code. An app that shows the trusted one again is
// opened again instead, and one that does not answer opens nothing.
func TestBrowserAStoppedPlaceIsDecidedInItsDialog(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l, apps, _ := stoppedLab(t)
		b := browse(t, l, nil)
		p := b.open(br, t, b.admin, s, false)
		p.visit("/sign-in")
		var code string
		b.at(func() { l.now = l.now.Add(time.Minute); code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/places")
		const dialog = `[data-dialog="changed"] `
		const look, trust, keep = "[data-look-again]", dialog + "[data-confirm]", dialog + "[data-cancel]"
		read := func(js string) string { t.Helper(); return p.text(js, true) }
		seen := func(sel string) string {
			t.Helper()
			return read(`[...document.querySelectorAll(` + "`" + dialog + sel + "`" + `)].filter((e) => e.checkVisibility()).map((e) => e.innerText.trim()).filter(Boolean).join("|")`)
		}
		ready := `!document.querySelector(` + "`" + trust + "`" + `).disabled`
		if got := read(`document.querySelector(".place-card .check.bad").innerText`); !strings.HasPrefix(got, "Stopped at ") || !strings.HasSuffix(got, ": the app showed a certificate you have not trusted.") {
			t.Fatalf("%dpx: the card says %q", s.width, got)
		}
		p.click(look)
		p.waitFor(ready, "the certificate the app shows now")
		if got := seen("h2"); got != "Monitoring's certificate changed" {
			t.Fatalf("%dpx: the dialog is named %q", s.width, got)
		}
		if got := seen(".fingerprint"); got != ownCert.Fingerprint()+"|"+renewed.Fingerprint() {
			t.Fatalf("%dpx: the dialog shows %q", s.width, got)
		}
		if got := seen(".eyebrow"); !strings.Contains(strings.ToLower(got), "|shown since ") {
			t.Fatalf("%dpx: the dialog dates them %q", s.width, got)
		}
		if got := seen("[data-confirm]") + "/" + seen("[data-fresh]"); got != "Trust the new one/" {
			t.Fatalf("%dpx: with a fresh code, the dialog offers %q", s.width, got)
		}
		if got := read(`String(document.documentElement.scrollWidth - document.documentElement.clientWidth) + document.activeElement.hasAttribute("data-cancel")`); got != "0true" {
			t.Errorf("%dpx: the dialog scrolls sideways or has not the focus: %s", s.width, got)
		}
		// Kept stopped, and looked at again while the app does not answer.
		p.click(keep)
		p.waitFor(`document.querySelector('[data-dialog="changed"]').hidden`, "the dialog closed")
		b.at(func() { apps.err = appcert.ErrNoAnswer })
		p.click(look)
		p.waitFor(`document.querySelector('`+dialog+`[data-say]').innerText.startsWith("Nothing answers at https://10.20.1.95.")`, "why there is nothing to trust")
		if read(`String(`+ready+`)`) != "false" {
			t.Fatalf("%dpx: a certificate no one sees now can be trusted", s.width)
		}
		p.click(keep)
		// The app shows the trusted certificate again.
		b.at(func() { apps.err = nil; apps.shows["10.20.1.95:443"] = ownCert })
		p.click(look)
		p.waitFor(ready, "the trusted certificate")
		if got := seen("h2") + "/" + seen(".fingerprint") + "/" + seen("[data-confirm]"); got != "Monitoring shows the trusted certificate again/"+ownCert.Fingerprint()+"/Open it again" {
			t.Fatalf("%dpx: the dialog says %q", s.width, got)
		}
		// As the admin decides, it shows another: nothing is trusted unseen.
		b.at(func() { apps.shows["10.20.1.95:443"] = renewed })
		p.click(trust)
		p.waitFor(`document.querySelector('`+dialog+`[data-say]').innerText === "`+sayAnother+`"`, "the other certificate")
		if got := seen("h2") + "/" + seen(".fingerprint") + "/" + seen("[data-confirm]"); got != "Monitoring's certificate changed/"+ownCert.Fingerprint()+"|"+renewed.Fingerprint()+"/Trust the new one" {
			t.Fatalf("%dpx: the dialog says %q", s.width, got)
		}
		// Eleven minutes on, trusting it asks for a code first.
		b.at(func() { l.now = l.now.Add(11 * time.Minute) })
		p.click(trust)
		p.waitFor(`!document.querySelector('[data-dialog="fresh"]').hidden`, "the code asked for")
		b.at(func() { code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-fresh-form]", code)
		b.audited("Leyla Aliyeva trusted the certificate Monitoring shows, SHA-256 " + renewed.Fingerprint() + ". Borte opens it again.")
		p.waitFor(`document.querySelector(".place-card .check")?.textContent.includes("Its own certificate, trusted on")`, "the card with its new certificate")
		p.calm()
	}
}

// TestBrowserAGroupIsGivenAWebPlace: in the group dialog, on a laptop and on
// a phone, a web place is picked by its name in the browser. "Always open,
// no code" appears only once a place reached directly is picked, and lists
// only such places; the sentence says the web place needs a code. What is
// saved is kept, and the dialog opened again shows it.
func TestBrowserAGroupIsGivenAWebPlace(t *testing.T) {
	br := startBrowser(t)
	for _, s := range []screen{laptopScreen, phoneScreen} {
		l, _, _ := wikiLab(t)
		b := browse(t, l, nil)
		p := b.open(br, t, b.admin, s, false)
		p.visit("/sign-in")
		var code string
		b.at(func() { l.now = l.now.Add(time.Minute); code = l.code("Leyla Aliyeva") })
		p.typeCode("form[data-sign-in]", code)
		p.at("/")
		p.visit("/people")
		read := func(js string) string { t.Helper(); return p.text(js, true) }
		pick := func(place string) string {
			return `[data-group-form] .pick:has(input[name="places"][data-name="` + place + `"])`
		}
		// open lists what may stay always open, and whether it is ticked.
		open := func() string {
			t.Helper()
			return read(`[...document.querySelectorAll('[data-open-set] input[name="open"]')].filter((i) => i.closest("label").checkVisibility()).map((i) => i.dataset.name + (i.checked ? "+" : "")).join(" ") + (document.querySelector("[data-open-set]").checkVisibility() ? "" : "hidden")`)
		}
		says := func() string {
			t.Helper()
			return read(`document.querySelector("[data-group-form] [data-reach]").innerText`)
		}
		p.click(`[data-group][data-name="Engineering"]`)
		if got := open(); got != "Git" {
			t.Fatalf("%dpx: at first, may stay open: %q", s.width, got)
		}
		if got, host := read(`document.querySelector('`+pick("Wiki")+` .pick-sub').innerText`), read(`location.hostname`); got != "wiki."+host {
			t.Fatalf("%dpx: the web place is offered as %q", s.width, got)
		}
		p.click(pick("Wiki"))
		if got := open(); got != "Git" {
			t.Fatalf("%dpx: with a web place, may stay open: %q", s.width, got)
		}
		p.click(`[data-open-set] .tag:has([data-name="Git"])`)
		if got := says(); got != "Rauf reaches Wiki with a code, 10 hours at a time, and Git always." {
			t.Fatalf("%dpx: the dialog says %q", s.width, got)
		}
		// With the web place alone, nothing may stay open, and Git's tick goes.
		p.click(pick("Git"))
		if got := open() + "/" + says(); got != "hidden/Rauf reaches Wiki with a code, 10 hours at a time." {
			t.Fatalf("%dpx: a web place alone: %q", s.width, got)
		}
		p.click(pick("Git"))
		if got := open(); got != "Git" {
			t.Fatalf("%dpx: Git picked again: %q", s.width, got)
		}
		if got := read(`String(document.documentElement.scrollWidth - document.documentElement.clientWidth) + [...document.querySelectorAll("[data-group-form] .pick")].some((e) => e.scrollWidth > e.clientWidth)`); got != "0false" {
			t.Errorf("%dpx: the dialog is too wide: %s", s.width, got)
		}
		p.click(`[data-group-form] button[type=submit]`)
		b.audited("Leyla Aliyeva changed the group Engineering, now opening Git and Wiki with a code, 10 hours at a time, with Rauf in it.")
		p.at("/people")
		p.waitFor(`document.querySelector('[data-group][data-name="Engineering"]')?.dataset.places.split(" ").length === 2`, "the group's card with both places")
		p.click(`[data-group][data-name="Engineering"]`)
		if got := read(`[...document.querySelectorAll('[data-group-form] input[name="places"]')].filter((i) => i.checked).map((i) => i.dataset.name).sort().join(" ")`) + "/" + open(); got != "Git Wiki/Git" {
			t.Fatalf("%dpx: opened again, the dialog shows %q", s.width, got)
		}
		p.calm()
	}
}
