package pages

import (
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
