package pages

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/passkey"
)

// ownDialog is the gate page's dialog of an admin's own passkeys.
const ownDialog = `[data-dialog="own-passkeys"]`

// openUntil is the unlock page's heading once the device is open.
const openUntil = `document.querySelector("h1")?.textContent.includes("Open until")`

// TestBrowserAPersonAddsAPasskeyAndUnlocksWithIt: in a browser with a
// platform authenticator, Nigar unlocks her phone with her code and adds a
// passkey there; once the window ends, the page offers it first and it
// unlocks the phone, and her laptop too; she removes it, and the page
// offers the code alone again.
func TestBrowserAPersonAddsAPasskeyAndUnlocksWithIt(t *testing.T) {
	br := startBrowser(t)
	u := newUnlockLab(t)
	b := browse(t, u.lab, u.unlockPagesAt)
	b.at(func() { b.as = phoneAt; u.lockAll() })
	p := b.open(br, t, b.device, phoneScreen, true)

	p.visit("/")
	if p.shown("[data-passkey-use]") {
		t.Fatal("a passkey is offered before Nigar keeps one")
	}
	var code string
	b.at(func() { code = u.codeOf(u.nigar) })
	p.typeCode("", code)
	p.waitFor(openUntil, "the phone to open")
	if !p.shown("[data-passkey-add]") {
		t.Fatal("the open phone offers no passkey")
	}
	var name string
	p.must(p.eval(`document.querySelector("[data-passkey-name]").value`, &name))
	if name != "Nigar's phone" {
		t.Fatalf("the name offered: %q", name)
	}
	p.click("[data-passkey-add]")
	p.waitFor(`document.querySelector(".passkey-row")`, "her passkey's row")
	if n := p.held(); n != 1 {
		t.Fatalf("the authenticator holds %d passkeys", n)
	}
	var kept []passkey.Passkey
	b.at(func() { kept = u.passkeysOf(u.nigar) })
	if len(kept) != 1 || kept[0].Name != "Nigar's phone" {
		t.Fatalf("kept %+v", kept)
	}
	b.audited("Nigar added a passkey, Nigar's phone, on Phone (10.77.0.20, Nigar's)")

	// The window ends: the page offers two ways in, the passkey waiting at
	// the first and the code's boxes shut away until "App code" opens them.
	b.at(func() { u.now = u.now.Add(unlock10); u.lockAll() })
	p.visit("/")
	if !p.shown("[data-passkey-use]") || !p.shown("[data-way-app]") || !p.focused("[data-passkey-use]") || p.shown("#unlock-code") {
		t.Fatalf("the locked phone: passkey shown %v and focused %v, App code shown %v, boxes shown %v",
			p.shown("[data-passkey-use]"), p.focused("[data-passkey-use]"), p.shown("[data-way-app]"), p.shown("#unlock-code"))
	}
	p.click("[data-way-app]")
	if !p.shown("#unlock-code") || !p.focused("#unlock-code .code input") {
		t.Fatal("App code does not open the boxes at the first one")
	}
	var expanded string
	p.must(p.eval(`document.querySelector("[data-way-app]").getAttribute("aria-expanded")`, &expanded))
	if expanded != "true" {
		t.Fatalf("App code says aria-expanded=%q once open", expanded)
	}
	p.click("[data-way-app]")
	if p.shown("#unlock-code") {
		t.Fatal("App code does not shut the boxes again")
	}
	p.click("[data-passkey-use]")
	p.waitFor(openUntil, "the passkey to open the phone")
	b.audited("Nigar unlocked Phone (10.77.0.20, Nigar's) by using their passkey Nigar's phone")
	// Opened by her passkey, the phone holds one: no offer to add another,
	// but she may remove one for the ten minutes.
	if p.shown("[data-passkey-add]") || !p.shown("[data-passkey-remove]") {
		t.Fatalf("the page a passkey opened: add offered %v, remove offered %v", p.shown("[data-passkey-add]"), p.shown("[data-passkey-remove]"))
	}

	// The same passkey unlocks her laptop.
	b.at(func() { b.as = laptopAt })
	p.visit("/")
	p.click("[data-passkey-use]")
	p.waitFor(openUntil, "the passkey to open the laptop")
	b.audited("Nigar unlocked Laptop (10.77.0.21, Nigar's) by using their passkey Nigar's phone")

	// She removes it there, asked first; the page then offers the code alone.
	p.click("[data-passkey-remove]")
	p.click("[data-passkey-ask]:not([hidden]) [data-passkey-gone]")
	p.waitFor(`!document.querySelector(".passkey-row")`, "her passkey to go")
	b.at(func() { kept = u.passkeysOf(u.nigar) })
	if len(kept) != 0 {
		t.Fatalf("kept %+v", kept)
	}
	b.audited("Nigar removed their passkey Nigar's phone")
	b.at(func() { u.lockAll() })
	p.visit("/")
	if p.shown("[data-passkey-use]") {
		t.Fatal("a removed passkey is offered")
	}
	p.calm()
}

// TestBrowserAnAdminSignsInAndConfirmsWithAPasskey: at a laptop's size and
// a phone's, in a browser with a platform authenticator, Leyla, who keeps
// a passkey on her old phone, signs in with her code and adds a passkey on
// the gate's page; signed out, the sign-in page offers it first and it
// signs her in; signed in by a recovery code, it answers the fresh check
// that removing the old phone's passkey asks; it unlocks her laptop again
// and sends everyone out. Each is in the audit log.
func TestBrowserAnAdminSignsInAndConfirmsWithAPasskey(t *testing.T) {
	br := startBrowser(t)
	for _, size := range []struct {
		name   string
		screen screen
	}{{"laptop", laptopScreen}, {"phone", phoneScreen}} {
		t.Run(size.name, func(t *testing.T) {
			l := newLab(t)
			l.leylasLaptop()
			l.keepAdminKey("Leyla Aliyeva", "Leyla's old phone")
			b := browse(t, l, nil)
			p := b.open(br, t, b.admin, size.screen, true)
			rows := func(n int) {
				t.Helper()
				p.waitFor(fmt.Sprintf(`document.querySelectorAll('%s .passkey-row').length === %d`, ownDialog, n), fmt.Sprintf("%d passkey rows", n))
			}

			// Her code, then a passkey of her own.
			p.visit("/sign-in")
			var code string
			b.at(func() { code = l.code("Leyla Aliyeva") })
			p.typeCode("form[data-sign-in]", code)
			p.at("/")
			p.visit("/gate")
			p.click("[data-own-passkeys]")
			rows(1)
			p.fill(ownDialog+" [data-passkey-name]", 0, "Leyla's laptop")
			p.click(ownDialog + " [data-passkey-add]")
			rows(2)
			if n := p.held(); n != 1 {
				t.Fatalf("the authenticator holds %d passkeys", n)
			}
			b.audited("Leyla Aliyeva added a passkey of their own, Leyla's laptop: on one device only.")
			p.press("Escape")

			// Signed out, the sign-in page offers it first, and it signs her in.
			p.menu("[data-sign-out]")
			p.at("/sign-in")
			byPasskey, byCode := "form[data-sign-in] [data-passkey-use]", `form[data-sign-in] button[type=submit][data-way="recovery"]`
			if !p.shown(byPasskey) || !p.focused(byPasskey) || !p.shown("form[data-sign-in] [data-way-app]") || p.shown("#signin-code") || p.shown(byCode) {
				t.Fatalf("the sign-in page: passkey shown %v and focused %v, App code shown %v, boxes shown %v, recovery's button shown %v",
					p.shown(byPasskey), p.focused(byPasskey), p.shown("form[data-sign-in] [data-way-app]"), p.shown("#signin-code"), p.shown(byCode))
			}
			p.click(byPasskey)
			p.at("/")
			b.audited("Leyla Aliyeva signed in with their passkey Leyla's laptop.")

			// Signed in by a recovery code, removing the old phone's passkey
			// asks for a fresh check, which her passkey answers.
			p.menu("[data-sign-out]")
			p.at("/sign-in")
			p.click("[data-switch]")
			var recovery string
			b.at(func() { recovery = l.codes["Leyla Aliyeva"][0] })
			p.fill("#recovery", 0, recovery)
			p.click(byCode)
			p.at("/")
			p.visit("/gate")
			p.click("[data-own-passkeys]")
			rows(2)
			p.clickOn("the old phone's Remove", `[...document.querySelectorAll('`+ownDialog+` .passkey-row')].find((r) => r.textContent.includes("old phone"))?.querySelector("[data-passkey-remove]")`)
			p.click(ownDialog + " [data-passkey-ask]:not([hidden]) [data-passkey-gone]")
			fresh := `[data-dialog="fresh"]`
			p.waitFor(`document.querySelector('`+fresh+`').checkVisibility()`, "the fresh check")
			if got := p.text(fresh+" h2", false); got != "Confirm it is you" {
				t.Fatalf("the fresh check says %q", got)
			}
			if !p.shown(fresh+" [data-way-app]") || p.shown("#fresh-code") || !p.focused(fresh+" [data-passkey-use]") {
				t.Fatal("the fresh check opens with its code boxes, or without the passkey waiting first")
			}
			p.click(fresh + " [data-passkey-use]")
			b.audited("Leyla Aliyeva confirmed with their passkey Leyla's laptop.")
			b.audited("Leyla Aliyeva removed their passkey Leyla's old phone.")
			rows(1)
			p.press("Escape")

			// It unlocks her laptop again. The dialog opens with the code
			// shut away each time, whatever was chosen in it before.
			p.visit("/gate")
			own := `[data-dialog="unlock-own"]`
			p.menu("[data-unlock-own]")
			p.click(own + " [data-way-app]")
			p.press("Escape")
			p.waitFor(`!document.querySelector('`+own+`').checkVisibility()`, "the unlock dialog to close")
			p.menu("[data-unlock-own]")
			if p.shown("#unlock-own-code") || !p.focused(own+" [data-passkey-use]") {
				t.Fatalf("the unlock dialog opens again with its code out %v, the passkey focused %v", p.shown("#unlock-own-code"), p.focused(own+" [data-passkey-use]"))
			}
			p.click(own + " [data-passkey-use]")
			b.audited("Leyla Aliyeva unlocked Laptop (10.77.0.10, Leyla's) by using their passkey Leyla's laptop on the admin pages")

			// It sends everyone out, asked in its own dialog.
			p.visit("/gate")
			p.click("[data-everyone-out]")
			p.click(`[data-dialog="everyone-out"] [data-passkey-use]`)
			p.waitFor(`document.querySelector('[data-dialog="everyone-out"] [data-title]')?.textContent === "Everyone is out"`, "everyone to be out")
			b.audited("Leyla Aliyeva used their passkey Leyla's laptop to send everyone out.")
			b.at(func() {
				if len(l.admins()) != 0 {
					t.Error("an admin stays")
				}
			})
			p.calm()
		})
	}
}

// TestBrowserWithoutPasskeysOffersTheCodeAlone: Leyla keeps a passkey,
// made in another browser; in a browser without passkeys, her sign-in page
// and each dialog that asks for a code offer the code alone, as the main
// button, and her code signs her in and unlocks her laptop again.
func TestBrowserWithoutPasskeysOffersTheCodeAlone(t *testing.T) {
	br := startBrowser(t)
	l := newLab(t)
	l.leylasLaptop()
	l.keepAdminKey("Leyla Aliyeva", "Leyla's phone")
	b := browse(t, l, nil)
	p := b.open(br, t, b.admin, laptopScreen, false)

	p.visit("/sign-in")
	byCode := "form[data-sign-in] button[type=submit]"
	var class string
	p.must(p.eval(`document.querySelector('`+byCode+`').className`, &class))
	if p.shown("[data-passkey-use]") || !p.focused("form[data-sign-in] .code input") || strings.Contains(class, "secondary") || !strings.Contains(class, "signin-go") {
		t.Fatalf("the sign-in page: passkey shown %v, first box focused %v, code button %q", p.shown("[data-passkey-use]"), p.focused("form[data-sign-in] .code input"), class)
	}
	var code string
	b.at(func() { code = l.code("Leyla Aliyeva") })
	p.typeCode("form[data-sign-in]", code)
	p.at("/")

	p.visit("/gate")
	for dialog, want := range map[string]string{"fresh": "btn wide", "unlock-own": "btn wide", "everyone-out": "btn danger wide"} {
		var got struct {
			Hidden, Shut bool
			Class        string
		}
		p.must(p.eval(`(() => { const d = document.querySelector('[data-dialog="`+dialog+`"]');
			return {hidden: d.querySelector("[data-ways]").hidden, shut: d.querySelector(".way-open").hidden, class: d.querySelector("button[type=submit]").className}; })()`, &got))
		if !got.Hidden || got.Shut || got.Class != want {
			t.Errorf("%s: tiles hidden %v, code shut %v, code button %q", dialog, got.Hidden, got.Shut, got.Class)
		}
	}
	b.at(func() { l.now = l.now.Add(factor.Step * time.Second); code = l.code("Leyla Aliyeva") })
	p.menu("[data-unlock-own]")
	if p.shown(`[data-dialog="unlock-own"] [data-passkey-use]`) {
		t.Fatal("the unlock dialog offers a passkey")
	}
	p.typeCode(`[data-dialog="unlock-own"]`, code)
	b.audited("Leyla Aliyeva unlocked Laptop (10.77.0.10, Leyla's) by typing a code on the admin pages")
	p.calm()
}

// TestBrowserAPageWaitsForATimeFarAheadOfItsClock: on a phone whose clock
// is 30 days behind the gate's, the open unlock page waits for its window
// to end, as long as a browser can wait, rather than loading anew at once
// and again and again.
func TestBrowserAPageWaitsForATimeFarAheadOfItsClock(t *testing.T) {
	br := startBrowser(t)
	u := newUnlockLab(t)
	b := browse(t, u.lab, u.unlockPagesAt)
	b.at(func() {
		b.as = phoneAt
		u.lockAll()
		if w := u.unlock(phoneAt, u.codeOf(u.nigar)); w.Code != 200 {
			t.Errorf("unlocking: %d %s", w.Code, w.Body)
		}
	})
	p := b.open(br, t, b.device, phoneScreen, true)
	p.skew = -30 * 24 * time.Hour
	p.visit("/")
	p.waitFor(openUntil, "the open page")
	p.must(p.eval(`window.stays = true`, nil))
	time.Sleep(2 * time.Second)
	var stays bool
	if err := p.eval(`window.stays === true && performance.getEntriesByType("navigation")[0].type === "navigate"`, &stays); err != nil || !stays {
		t.Fatalf("the page loaded anew: %v", err)
	}
	p.calm()
}
