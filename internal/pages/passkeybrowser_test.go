package pages

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/passkey"
	"github.com/denyfirst/borte/internal/passkey/passkeytest"
)

// ownDialog is the gate page's dialog of an admin's own passkeys.
const ownDialog = `[data-dialog="own-passkeys"]`

// openUntil is the unlock page's heading once the device is open.
const openUntil = `document.querySelector("h1")?.textContent.includes("Open until")`

// TestBrowserAPersonAddsAPasskeyAndUnlocksWithIt: in a browser with a
// platform authenticator, Nigar keeps no passkey, so the Passkey tile opens
// the code under itself; once her code unlocks the phone, the page waits at
// "Save a passkey", and one tap saves it under the phone's name. Once the
// window ends, the page offers it first and it unlocks the phone, and her
// laptop too; she removes it, and the tile sets one up again.
// It runs twice: in Chromium as it is, and as Safari asks for a passkey,
// only inside the tap (likeSafari), where each passkey still works on the
// first tap.
func TestBrowserAPersonAddsAPasskeyAndUnlocksWithIt(t *testing.T) {
	br := startBrowser(t)
	for _, safari := range []bool{false, true} {
		t.Run(map[bool]string{false: "chromium", true: "safari"}[safari], func(t *testing.T) {
			aPersonAddsAPasskeyAndUnlocksWithIt(t, br, safari)
		})
	}
}

func aPersonAddsAPasskeyAndUnlocksWithIt(t *testing.T, br *browser, safari bool) {
	u := newUnlockLab(t)
	b := browse(t, u.lab, u.unlockPagesAt)
	b.at(func() { b.as = phoneAt; u.lockAll() })
	p := b.open(br, t, b.device, phoneScreen, true)
	if safari {
		p.likeSafari()
	}

	p.visit("/")
	if p.shown("[data-passkey-use]") || !p.shown("[data-passkey-setup]") || !p.focused("[data-passkey-setup]") || p.shown("#unlock-code") {
		t.Fatalf("the locked phone with no passkey: passkey to use %v, to set up %v and focused %v, boxes shown %v",
			p.shown("[data-passkey-use]"), p.shown("[data-passkey-setup]"), p.focused("[data-passkey-setup]"), p.shown("#unlock-code"))
	}
	p.click("[data-passkey-setup]")
	if !p.shown("#unlock-code.under-go") || !p.shown(`[data-way-say="setup"]`) || p.shown(`[data-way-say="none"]`) ||
		!p.focused("#unlock-code .code input") || p.attr("[data-passkey-setup]", "aria-expanded") != "true" ||
		p.attr("[data-way-app]", "aria-expanded") != "false" {
		t.Fatal("the Passkey tile does not open the code under itself, with what follows it")
	}
	// App code moves the panel under its own tile, without the line; the
	// Passkey tile brings it back.
	p.click("[data-way-app]")
	if !p.shown("#unlock-code") || p.shown("#unlock-code.under-go") || p.shown(`[data-way-say="setup"]`) ||
		p.attr("[data-passkey-setup]", "aria-expanded") != "false" {
		t.Fatal("App code does not take the panel under its own tile")
	}
	p.click("[data-passkey-setup]")
	var code string
	b.at(func() { code = u.codeOf(u.nigar) })
	for i, d := range code {
		p.fill("#unlock-code .code input", i, string(d))
	}
	p.waitFor(openUntil, "the phone to open")
	if !p.shown("[data-keep]") || !p.focused("[data-passkey-add]") || p.shown("[data-passkeys]") {
		t.Fatalf("the open phone: card shown %v, Save focused %v, list shown %v",
			p.shown("[data-keep]"), p.focused("[data-passkey-add]"), p.shown("[data-passkeys]"))
	}
	var hash string
	p.must(p.eval(`location.hash`, &hash))
	if hash != "" {
		t.Fatalf("the page keeps %q in its address", hash)
	}
	p.click("[data-passkey-add]")
	p.waitFor(`document.querySelector(".passkey-row")`, "her passkey's row")
	if n := p.held(); n != 1 {
		t.Fatalf("the authenticator holds %d passkeys", n)
	}
	var kept []passkey.Passkey
	b.at(func() { kept = u.passkeysOf(u.nigar) })
	if len(kept) != 1 || kept[0].Name != "Phone" {
		t.Fatalf("kept %+v", kept)
	}
	b.audited("Nigar added a passkey, Phone, on Phone (10.77.0.20, Nigar's)")
	if p.shown("[data-keep]") {
		t.Fatal("the card offers a second passkey on the phone that saved one")
	}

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
	b.audited("Nigar unlocked Phone (10.77.0.20, Nigar's) by using their passkey Phone")
	// Opened by her passkey, the phone holds one: no offer to add another,
	// but she may remove one for the ten minutes.
	if p.shown("[data-passkey-add]") || !p.shown("[data-passkey-remove]") {
		t.Fatalf("the page a passkey opened: add offered %v, remove offered %v", p.shown("[data-passkey-add]"), p.shown("[data-passkey-remove]"))
	}

	// A browser that holds none of her passkeys: the prompt finds none,
	// so the code opens under the Passkey tile and says so; once the code
	// unlocks, the page waits at "Save a passkey". Nothing was sent.
	b.at(func() { u.now = u.now.Add(time.Minute); u.lockAll() })
	q := b.open(br, t, b.device, phoneScreen, true)
	if safari {
		q.likeSafari()
	}
	q.visit("/")
	var before int
	b.at(func() { before = len(u.audit()) })
	q.click("[data-passkey-use]")
	q.waitFor(`!document.querySelector("#unlock-code").hidden`, "the code to open under the Passkey tile")
	if !q.shown("#unlock-code.under-go") || !q.shown(`[data-way-say="none"]`) || q.shown(`[data-way-say="setup"]`) ||
		!q.focused("#unlock-code .code input") || q.attr("[data-passkey-use]", "aria-expanded") != "true" ||
		q.attr("[data-passkey-use]", "aria-controls") != "unlock-code" {
		t.Fatal("a browser with none of her passkeys does not open the code under the Passkey tile")
	}
	var after int
	b.at(func() { after = len(u.audit()) })
	if after != before {
		t.Fatalf("finding no passkey recorded %d lines", after-before)
	}
	b.at(func() { code = u.codeOf(u.nigar) })
	for i, d := range code {
		q.fill("#unlock-code .code input", i, string(d))
	}
	q.waitFor(openUntil, "the code to open the phone")
	if !q.shown("[data-keep]") || !q.focused("[data-passkey-add]") {
		t.Fatal("the code typed under the Passkey tile does not lead to Save a passkey")
	}
	// "Not now" puts the card away.
	q.click("[data-keep-later]")
	if q.shown("[data-keep]") {
		t.Fatal("Not now leaves the card")
	}
	q.calm()

	// The same passkey unlocks her laptop.
	b.at(func() { b.as = laptopAt })
	p.visit("/")
	p.click("[data-passkey-use]")
	p.waitFor(openUntil, "the passkey to open the laptop")
	b.audited("Nigar unlocked Laptop (10.77.0.21, Nigar's) by using their passkey Phone")

	// She removes it there, asked first; the tile then sets one up again.
	p.click("[data-passkey-remove]")
	p.click("[data-passkey-ask]:not([hidden]) [data-passkey-gone]")
	p.waitFor(`!document.querySelector(".passkey-row")`, "her passkey to go")
	b.at(func() { kept = u.passkeysOf(u.nigar) })
	if len(kept) != 0 {
		t.Fatalf("kept %+v", kept)
	}
	b.audited("Nigar removed their passkey Phone")
	b.at(func() { u.lockAll() })
	p.visit("/")
	if p.shown("[data-passkey-use]") || !p.shown("[data-passkey-setup]") {
		t.Fatal("a removed passkey is offered, or none set up")
	}
	p.calm()
}

// TestBrowserAPromptPutAwaySaysWhatThisDeviceHolds: a passkey prompt put
// away and a device that holds none of the person's passkeys come back
// from the browser alike, so the unlock page tells them apart by what this
// browser remembers on the pages' own origin: the IDs of her passkeys that
// its own authenticator saved or used here, and only those Borte still
// lists. Nigar's phone, holding none of hers, opens the code under the
// Passkey tile after "No passkey on this phone yet?", and once her code
// unlocks it, offers to save one. Once it has saved one, a prompt put away
// says "Passkey not used" in a line, and the code stays shut: under the
// Passkey tile the code opens only to set one up. App code opens it and
// puts that line away, and no other, and her code then offers no second
// passkey. A passkey removed from Borte is forgotten, a damaged memory
// reads as none, and a passkey from an authenticator that is not the
// device's own, as a security key or a phone through its QR code, is not
// remembered. A prompt put away reaches no audit line and counts no wrong
// try. It runs in Chromium and as Safari asks.
func TestBrowserAPromptPutAwaySaysWhatThisDeviceHolds(t *testing.T) {
	br := startBrowser(t)
	for _, safari := range []bool{false, true} {
		t.Run(map[bool]string{false: "chromium", true: "safari"}[safari], func(t *testing.T) {
			aPromptPutAwaySaysWhatThisDeviceHolds(t, br, safari)
		})
	}
}

func aPromptPutAwaySaysWhatThisDeviceHolds(t *testing.T, br *browser, safari bool) {
	const sayNotUsed = "Passkey not used. Try it again, or choose App code."
	u := newUnlockLab(t)
	b := browse(t, u.lab, u.unlockPagesAt)
	// A passkey on another device of hers: the phone's page offers to use
	// one, and the phone holds none of them.
	b.at(func() {
		u.unlock(laptopAt, u.codeOf(u.nigar))
		if _, w := u.addPasskey(laptopAt, passkeytest.New(labParty, passkey.ES256, false), "Tablet"); w.Code != http.StatusOK {
			t.Fatal(w.Code, w.Body)
		}
		b.as = phoneAt
		u.lockAll()
	})
	p := b.open(br, t, b.device, phoneScreen, true)
	if safari {
		p.likeSafari()
	}
	const here = "borte-passkeys-here"
	remembered := func(on *tab) []string {
		t.Helper()
		var ids []string
		on.must(on.eval(`JSON.parse(localStorage.getItem(`+quoted(here)+`) || "[]")`, &ids))
		return ids
	}
	// putAway has the tab's authenticator turn the prompt down, as a
	// person who puts it away.
	putAway := func(on *tab, away bool) {
		t.Helper()
		on.do("WebAuthn.setUserVerified", map[string]any{"authenticatorId": on.auth, "isUserVerified": !away}, nil)
	}
	locked := func(on *tab) {
		t.Helper()
		b.at(func() { u.now = u.now.Add(unlock10); u.lockAll() })
		on.visit("/")
		if safari {
			on.waitFor(`window.__borteSafari.pending === 0`, "the challenge asked for before the tap")
		}
	}
	saying := func(on *tab) string {
		t.Helper()
		var s string
		on.must(on.eval(`document.querySelector("form[data-unlock] [data-say]").textContent`, &s))
		return s
	}
	// quietly does what, which reaches no audit line and counts no wrong
	// try.
	quietly := func(what string, do func()) {
		t.Helper()
		var lines int
		b.at(func() { lines = len(u.audit()) })
		do()
		b.at(func() {
			if got := len(u.audit()); got != lines {
				t.Errorf("%s: %d audit lines, not %d", what, got, lines)
			}
			if n := u.codeState(u.nigar).Failures; n != 0 {
				t.Errorf("%s: %d wrong tries", what, n)
			}
		})
	}
	// none taps the Passkey tile, which finds none of hers: the code opens
	// under it, after "No passkey on this phone yet?", to set one up.
	none := func(on *tab, what string) {
		t.Helper()
		quietly(what, func() {
			on.click("[data-passkey-use]")
			on.waitFor(`!document.querySelector("#unlock-code").hidden`, what+": the code to open under the Passkey tile")
			if !on.shown(`[data-way-say="none"]`) || on.shown(`[data-way-say="setup"]`) || !on.shown("#unlock-code.under-go") ||
				!on.focused("#unlock-code .code input") || on.attr("[data-passkey-use]", "aria-expanded") != "true" || saying(on) != "" {
				t.Fatalf("%s: the code does not open under the Passkey tile after its line", what)
			}
		})
	}
	// quiet says whether the page's line has the colour of the panel's
	// own lines, not an error's.
	quiet := func(on *tab) bool {
		t.Helper()
		var same bool
		on.must(on.eval(`getComputedStyle(document.querySelector("form[data-unlock] [data-say]")).color === getComputedStyle(document.querySelector(".way-say")).color`, &same))
		return same
	}
	// notUsed taps the Passkey tile and puts the prompt away: a line says
	// so, the tiles wait with the Passkey tile in focus, and the code stays
	// shut, so a phone's keyboard stays down.
	notUsed := func(on *tab, what string) {
		t.Helper()
		quietly(what, func() {
			on.click("[data-passkey-use]")
			on.waitFor(`document.querySelector("form[data-unlock] [data-say]").textContent === `+quoted(sayNotUsed), what+": the line")
			if on.shown("#unlock-code") || !on.focused("[data-passkey-use]") || on.attr("[data-passkey-use]", "aria-expanded") != "" ||
				on.attr("form[data-unlock] [data-say]", "data-kind") != "note" || !quiet(on) {
				t.Fatalf("%s: code shown %v, Passkey focused %v, aria-expanded %q", what,
					on.shown("#unlock-code"), on.focused("[data-passkey-use]"), on.attr("[data-passkey-use]", "aria-expanded"))
			}
		})
	}
	typed := func(on *tab) {
		t.Helper()
		var code string
		b.at(func() { code = u.codeOf(u.nigar) })
		for i, d := range code {
			on.fill("#unlock-code .code input", i, string(d))
		}
		on.waitFor(openUntil, "the code to open the device")
	}
	hash := func(on *tab) string {
		t.Helper()
		var h string
		on.must(on.eval(`location.hash`, &h))
		return h
	}
	idOf := func(name string) string {
		t.Helper()
		var kept []passkey.Passkey
		b.at(func() { kept = u.passkeysOf(u.nigar) })
		for _, k := range kept {
			if k.Name == name {
				return b64.EncodeToString(k.ID)
			}
		}
		t.Fatalf("no passkey %q among %+v", name, kept)
		return ""
	}

	// None of hers on the phone: "No passkey on this phone yet?", and the
	// code leads to "Save a passkey", which is remembered once saved.
	locked(p)
	none(p, "a phone with none of hers")
	if got := remembered(p); len(got) != 0 {
		t.Fatalf("a phone with none of hers remembers %q", got)
	}
	typed(p)
	if !p.shown("[data-keep]") || !p.focused("[data-passkey-add]") {
		t.Fatal("the code typed under the Passkey tile does not lead to Save a passkey")
	}
	p.click("[data-passkey-add]")
	p.waitFor(`document.querySelectorAll(".passkey-row").length === 2`, "her phone's passkey's row")
	b.audited("Nigar added a passkey, Phone, on Phone (10.77.0.20, Nigar's)")
	phone := idOf("Phone")
	if got := remembered(p); len(got) != 1 || got[0] != phone {
		t.Fatalf("the phone that saved her passkey remembers %q, not %q", got, phone)
	}

	// Her passkey on the phone, its prompt put away: "Passkey not used",
	// with the code still shut. App code opens it and puts the line away,
	// and her code then offers no second passkey.
	locked(p)
	putAway(p, true)
	notUsed(p, "her phone's passkey put away")
	p.click("[data-way-app]")
	if !p.shown("#unlock-code") || p.shown("#unlock-code.under-go") || !p.focused("#unlock-code .code input") || saying(p) != "" {
		t.Fatalf("App code after the line: code shown %v, under the Passkey tile %v, line %q",
			p.shown("#unlock-code"), p.shown("#unlock-code.under-go"), saying(p))
	}
	typed(p)
	if p.shown("[data-keep]") || hash(p) != "" || !p.shown("[data-passkeys]") {
		t.Fatalf("the code after her phone's passkey was put away: card shown %v, address %q, list shown %v",
			p.shown("[data-keep]"), hash(p), p.shown("[data-passkeys]"))
	}

	// Used, it opens the phone and is remembered once, last, among at
	// most ten.
	putAway(p, false)
	locked(p)
	many := []string{phone}
	for i := range 11 {
		many = append(many, fmt.Sprintf("other%d", i))
	}
	p.must(p.eval(`localStorage.setItem(`+quoted(here)+`, `+quoted(`["`+strings.Join(many, `","`)+`"]`)+`)`, nil))
	p.click("[data-passkey-use]")
	p.waitFor(openUntil, "her passkey to open the phone")
	b.audited("Nigar unlocked Phone (10.77.0.20, Nigar's) by using their passkey Phone")
	if got := remembered(p); len(got) != 10 || got[9] != phone || strings.Count(strings.Join(got, " "), phone) != 1 {
		t.Fatalf("the phone that used her passkey remembers %q", got)
	}

	// Removed from Borte, it is forgotten: the phone still holds it, but
	// Borte no longer lists it.
	p.click(`.passkey-row:has(+ [data-passkey-ask="` + phone + `"]) [data-passkey-remove]`)
	p.click(`[data-passkey-ask="` + phone + `"] [data-passkey-gone]`)
	p.waitFor(`document.querySelectorAll(".passkey-row").length === 1`, "her phone's passkey to go")
	b.audited("Nigar removed their passkey Phone")
	if n := p.held(); n != 1 {
		t.Fatalf("the phone's authenticator holds %d passkeys", n)
	}
	locked(p)
	none(p, "a passkey Borte no longer lists")
	var gone bool
	p.must(p.eval(`localStorage.getItem(`+quoted(here)+`) === null`, &gone))
	if !gone {
		t.Fatalf("the phone still remembers %q", remembered(p))
	}

	// A damaged memory reads as none, and is cleared.
	for _, damaged := range []string{`{`, `"` + phone + `"`, `[1,{"id":"x"},null]`, `{"0":"x"}`} {
		p.must(p.eval(`localStorage.setItem(`+quoted(here)+`, `+quoted(damaged)+`)`, nil))
		locked(p)
		none(p, "a memory of "+damaged)
		p.must(p.eval(`localStorage.getItem(`+quoted(here)+`) === null`, &gone))
		if !gone {
			t.Fatalf("a memory of %s is kept", damaged)
		}
	}
	p.calm()

	// A passkey saved through an authenticator that is not the laptop's
	// own, as a security key, is not remembered there: put away, it says
	// "No passkey on this laptop yet?", and her code offers to save one.
	b.at(func() { b.as = laptopAt })
	l := b.open(br, t, b.device, laptopScreen, true)
	l.do("WebAuthn.removeVirtualAuthenticator", map[string]any{"authenticatorId": l.auth}, nil)
	var key struct {
		ID string `json:"authenticatorId"`
	}
	l.do("WebAuthn.addVirtualAuthenticator", map[string]any{"options": map[string]any{
		"protocol": "ctap2", "transport": "usb", "hasResidentKey": true, "hasUserVerification": true,
		"isUserVerified": true, "automaticPresenceSimulation": true}}, &key)
	l.auth = key.ID
	if safari {
		l.likeSafari()
	}
	locked(l)
	none(l, "a laptop with none of hers")
	typed(l)
	l.click("[data-passkey-add]")
	l.waitFor(`document.querySelectorAll(".passkey-row").length === 2`, "the security key's passkey's row")
	b.audited("Nigar added a passkey, Laptop, on Laptop (10.77.0.21, Nigar's)")
	if got := remembered(l); len(got) != 0 {
		t.Fatalf("the laptop remembers %q, saved through a security key", got)
	}
	locked(l)
	l.click("[data-passkey-use]")
	l.waitFor(openUntil, "the security key's passkey to open the laptop")
	b.audited("Nigar unlocked Laptop (10.77.0.21, Nigar's) by using their passkey Laptop")
	if got := remembered(l); len(got) != 0 {
		t.Fatalf("the laptop remembers %q, used through a security key", got)
	}
	locked(l)
	putAway(l, true)
	none(l, "a security key's passkey put away")
	typed(l)
	if !l.shown("[data-keep]") || hash(l) != "" || !l.focused("[data-passkey-add]") {
		t.Fatal("the code after a security key's passkey was put away does not lead to Save a passkey")
	}
	l.calm()

	// App code puts away only the line about a passkey not used: a page
	// that wrong codes closed keeps saying so.
	locked(l)
	l.click("[data-way-app]")
	for i := 1; !strings.Contains(saying(l), "closed until"); i++ {
		if i > 10 {
			t.Fatalf("ten wrong codes did not close unlocking: %q", saying(l))
		}
		var wrong string
		b.at(func() { wrong = u.wrongOf(u.nigar) })
		for j, d := range wrong {
			l.fill("#unlock-code .code input", j, string(d))
		}
		l.waitFor(`(() => { const say = document.querySelector("form[data-unlock] [data-say]").textContent;
			return say.includes("closed until") || (say !== "" && !document.querySelector("form[data-unlock] button[type=submit]").disabled &&
				document.querySelector("#unlock-code .code input").value === ""); })()`, "Borte's answer to a wrong code")
	}
	l.click("[data-way-app]")
	if !strings.Contains(saying(l), "closed until") {
		t.Fatalf("App code put away %q", saying(l))
	}
}

// TestBrowserAPasskeyIsAskedForInsideTheTap: on a phone that asks for a
// passkey only inside the tap, as Safari does (likeSafari), Nigar's
// passkey opens her phone at the first tap, with the challenge the page
// asked for before it. In view, the page asks anew as its challenge nears
// its end; one too old is never used, and a tap without one in hand is
// late: the browser will not open its prompt, the page says so and asks
// for the tap again, and the next tap opens the phone; a late tap counts
// as no wrong try and reaches no audit line. Two late taps in a row are
// taken as a prompt put away. After a prompt put away, or a passkey Borte
// does not take, the next tap has a new challenge in hand, and when
// borted starts again the page loads anew by itself and asks again. The
// prompt is given what is left of its challenge, less five seconds.
func TestBrowserAPasskeyIsAskedForInsideTheTap(t *testing.T) {
	br := startBrowser(t)
	u := newUnlockLab(t)
	b := browse(t, u.lab, u.unlockPagesAt)
	b.at(func() { b.as = phoneAt; u.lockAll() })
	p := b.open(br, t, b.device, phoneScreen, true)
	p.likeSafari()
	const begin = "/api/passkey/unlock/begin"
	begins := func() int {
		t.Helper()
		var n int
		p.must(p.eval(`window.__borteSafari.begins[`+quoted(begin)+`] || 0`, &n))
		return n
	}
	// later moves the page's clock on, and hidden hides the page from the
	// page's own eyes, so it asks for nothing while out of view.
	later := func(d time.Duration) {
		t.Helper()
		p.must(p.eval(fmt.Sprintf(`(() => { const now = Date.now; Date.now = () => now() + %d; })()`, d.Milliseconds()), nil))
	}
	hidden := func() {
		t.Helper()
		p.must(p.eval(`Object.defineProperty(document, "hidden", { configurable: true, get: () => true })`, nil))
	}
	locked := func() {
		t.Helper()
		b.at(func() { u.now = u.now.Add(unlock10); u.lockAll() })
		p.visit("/")
		p.waitFor(`window.__borteSafari.pending === 0`, "the challenge asked for before the tap")
	}
	quiet := func(what string, lines int) {
		t.Helper()
		b.at(func() {
			if got := len(u.audit()); got != lines {
				t.Errorf("%s: %d audit lines, not %d", what, got, lines)
			}
			if n := u.codeState(u.nigar).Failures; n != 0 {
				t.Errorf("%s: %d wrong tries", what, n)
			}
		})
	}

	// Her code, then a passkey saved at the first tap.
	p.visit("/")
	p.click("[data-passkey-setup]")
	var code string
	b.at(func() { code = u.codeOf(u.nigar) })
	for i, d := range code {
		p.fill("#unlock-code .code input", i, string(d))
	}
	p.waitFor(openUntil, "the phone to open")
	p.click("[data-passkey-add]")
	p.waitFor(`document.querySelector(".passkey-row")`, "her passkey's row")

	// The prompt is given what is left of its challenge, less five seconds:
	// at most 295 seconds to save one, and 75 to use one asked for 40
	// seconds before the tap.
	locked()
	later(40 * time.Second)
	p.click("[data-passkey-use]")
	p.waitFor(openUntil, "the passkey to open the phone")
	var timeouts []string
	p.must(p.eval(`JSON.parse(sessionStorage.getItem("borte-test-timeouts") || "[]")`, &timeouts))
	gave := func(call string, low, high int) {
		t.Helper()
		for _, s := range timeouts {
			var n int
			if _, err := fmt.Sscanf(s, call+" %d", &n); err == nil {
				if n <= low || n > high {
					t.Fatalf("the prompt to %s was given %d ms", call, n)
				}
				return
			}
		}
		t.Fatalf("no call to %s among %q", call, timeouts)
	}
	gave("create", 290000, 295000)
	gave("get", 70000, 75000)

	// In view, the page asks anew as its challenge nears its end, and the
	// tap takes the new one.
	locked()
	if n := begins(); n != 1 {
		t.Fatalf("the locked page asked for %d challenges", n)
	}
	later(81 * time.Second)
	p.waitFor(`window.__borteSafari.begins[`+quoted(begin)+`] === 2 && window.__borteSafari.pending === 0`, "a new challenge as the first nears its end")
	p.click("[data-passkey-use]")
	p.waitFor(openUntil, "the passkey to open the phone at the first tap")
	b.audited("Nigar unlocked Phone (10.77.0.20, Nigar's) by using their passkey Phone")

	// One too old is not used: the tap is late, the prompt does not open,
	// and the page says to try again, with the code still shut away. The
	// next tap opens the phone.
	locked()
	var lines int
	b.at(func() { lines = len(u.audit()) })
	hidden()
	later(90 * time.Second)
	p.click("[data-passkey-use]")
	p.waitFor(`document.querySelector("form[data-unlock] [data-say]")?.textContent === "The passkey prompt did not open. Try again."`, "the page to ask for the tap again")
	if p.shown("#unlock-code") || p.attr("[data-passkey-use]", "aria-expanded") != "" {
		t.Fatal("a late tap opens the code under the Passkey tile")
	}
	quiet("a late tap", lines)
	p.click("[data-passkey-use]")
	p.waitFor(openUntil, "the next tap to open the phone")
	b.audited("Nigar unlocked Phone (10.77.0.20, Nigar's) by using their passkey Phone")

	// Two late taps in a row are taken as a prompt put away: on the phone
	// that saved her passkey, a line says it was not used, and the code
	// stays shut.
	locked()
	b.at(func() { lines = len(u.audit()) })
	hidden()
	later(90 * time.Second)
	p.click("[data-passkey-use]")
	p.waitFor(`document.querySelector("form[data-unlock] [data-say]")?.textContent === "The passkey prompt did not open. Try again."`, "the page to ask for the tap again")
	later(90 * time.Second)
	p.click("[data-passkey-use]")
	p.waitFor(`document.querySelector("form[data-unlock] [data-say]")?.textContent === "Passkey not used. Try it again, or choose App code."`, "the page to say her passkey was not used")
	if p.shown("#unlock-code") {
		t.Fatal("two late taps open the code on the phone that saved her passkey")
	}
	quiet("two late taps", lines)
	var refused int
	p.must(p.eval(`window.__borteSafari.refused`, &refused))
	if refused != 2 {
		t.Fatalf("the browser refused %d calls, not the two late ones", refused)
	}

	// A prompt put away says so in a line; the page asks anew, and the
	// next tap opens the phone.
	locked()
	p.must(p.eval(`window.__borteSafari.refuse = true`, nil))
	p.click("[data-passkey-use]")
	p.waitFor(`document.querySelector("form[data-unlock] [data-say]")?.textContent === "Passkey not used. Try it again, or choose App code."`, "the page to say her passkey was not used")
	p.must(p.eval(`window.__borteSafari.refuse = false`, nil))
	p.click("[data-passkey-use]")
	p.waitFor(openUntil, "the next tap to open the phone")
	b.audited("Nigar unlocked Phone (10.77.0.20, Nigar's) by using their passkey Phone")

	// A passkey Borte does not take, here for a challenge that ended there
	// while the page kept it, counts as a wrong try, as before; the page
	// asks anew, and the next tap opens the phone.
	locked()
	b.at(func() { u.now = u.now.Add(2 * time.Minute) })
	p.click("[data-passkey-use]")
	p.waitFor(`document.querySelector("form[data-unlock] [data-say]")?.textContent.includes("passkey")`, "the page to say Borte did not take it")
	b.at(func() {
		if n := u.codeState(u.nigar).Failures; n != 1 {
			t.Errorf("an ended challenge counted %d wrong tries", n)
		}
	})
	p.click("[data-passkey-use]")
	p.waitFor(openUntil, "the next tap to open the phone")
	b.audited("Nigar unlocked Phone (10.77.0.20, Nigar's) by using their passkey Phone")

	// borted starts again, and the challenge the page holds goes with it:
	// the page loads anew by itself, asks again, and the first tap opens
	// the phone.
	locked()
	p.mark()
	b.startsAgain(func() { u.challenges.Forget(holderOf(u.phone)) })
	p.lookNow()
	p.reloaded(5*time.Second, "borted started again")
	p.waitFor(`window.__borteSafari.begins[`+quoted(begin)+`] === 1 && window.__borteSafari.pending === 0`, "the challenge asked for anew")
	p.click("[data-passkey-use]")
	p.waitFor(openUntil, "the first tap after the start to open the phone")
	b.audited("Nigar unlocked Phone (10.77.0.20, Nigar's) by using their passkey Phone")
	p.calm()
}

// attr is the attribute name of the first element sel finds: "" when it
// or the element is missing.
func (p *tab) attr(sel, name string) string {
	p.t.Helper()
	var v string
	p.must(p.eval(`document.querySelector(`+quoted(sel)+`)?.getAttribute(`+quoted(name)+`) ?? ""`, &v))
	return v
}

// TestBrowserAnAdminSignsInAndConfirmsWithAPasskey: at a laptop's size and
// a phone's, in a browser with a platform authenticator, Leyla, who keeps
// a passkey on her old phone, signs in with her code and adds a passkey on
// the gate's page; signed out, the sign-in page offers it first and it
// signs her in; signed in by a recovery code, it answers the fresh check
// that removing the old phone's passkey asks; it unlocks her laptop again
// and sends everyone out. Each is in the audit log. The sign-in page, open
// when borted starts again, loads anew by itself and asks again.
// At a phone's size it runs a third time as Safari asks for a passkey,
// only inside the tap (likeSafari), where each still works at once.
func TestBrowserAnAdminSignsInAndConfirmsWithAPasskey(t *testing.T) {
	br := startBrowser(t)
	for _, size := range []struct {
		name   string
		screen screen
		safari bool
	}{{"laptop", laptopScreen, false}, {"phone", phoneScreen, false}, {"phone-safari", phoneScreen, true}} {
		t.Run(size.name, func(t *testing.T) {
			l := newLab(t)
			l.leylasLaptop()
			l.keepAdminKey("Leyla Aliyeva", "Leyla's old phone")
			b := browse(t, l, nil)
			p := b.open(br, t, b.admin, size.screen, true)
			if size.safari {
				p.likeSafari()
			}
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
			// borted starts again under it, and its challenge goes: it loads
			// anew by itself, and asks again.
			p.mark()
			b.startsAgain(func() {
				for _, ad := range l.admins() {
					l.passkeys.Forget(signInHolder(ad, leylaAt))
				}
			})
			p.lookNow()
			p.reloaded(5*time.Second, "borted started again")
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
