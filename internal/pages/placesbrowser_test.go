package pages

import (
	"strings"
	"testing"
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
		l := webLab(t)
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
		p.waitFor(`document.querySelector("[data-web-say]").hidden`, "the sentence gone while the place is refused")
		// A name with a dot is refused under its own, which its whole field marks.
		p.fill(field("app"), 0, "http://10.20.1.85/")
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
