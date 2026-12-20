package pages

import (
	"slices"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/netwire"
	"github.com/denyfirst/borte/internal/session"
)

// mark marks the page, so its loading anew can be seen: a new page has no
// mark.
func (p *tab) mark() {
	p.t.Helper()
	p.must(p.eval(`window.borteTestMark = true`, nil))
}

// marked says the page is still the one marked.
func (p *tab) marked() bool {
	var ok bool
	_ = p.eval(`window.borteTestMark === true`, &ok)
	return ok
}

// lookNow has the page check its state at once, as on coming back to it,
// and waits until it has acted on what it found: a page that knows it has
// changed already loads anew without asking again.
func (p *tab) lookNow() {
	p.t.Helper()
	const fetched = `performance.getEntriesByType("resource").filter((e) => e.initiatorType === "fetch").length`
	var n int
	p.must(p.eval(fetched, &n))
	p.must(p.eval(`document.dispatchEvent(new Event("visibilitychange"))`, nil))
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var m int
		if !p.marked() || p.eval(fetched, &m) != nil || m > n {
			time.Sleep(300 * time.Millisecond)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.t.Fatal("the page neither checked its state nor loaded anew")
}

// reloaded waits until the page has loaded anew, within limit.
func (p *tab) reloaded(limit time.Duration, what string) {
	p.t.Helper()
	deadline := time.Now().Add(limit)
	for p.marked() || !p.ready() {
		if time.Now().After(deadline) {
			p.t.Fatalf("waited for the page to load anew: %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (p *tab) ready() bool {
	var ok bool
	_ = p.eval(`document.readyState === "complete"`, &ok)
	return ok
}

// TestBrowserAPageComesBackDuringItsCheck: Nigar comes back to her phone
// page while a check is on its way, answered before the phone's state
// changed. The page checks once more when that answer comes and shows the
// phone as it is, rather than as it was until the next check 15 seconds on.
// With nothing changed it checks once more too, and then rests; with a
// digit typed it stays, asking no more.
func TestBrowserAPageComesBackDuringItsCheck(t *testing.T) {
	br := startBrowser(t)
	u := newUnlockLab(t)
	b := browse(t, u.lab, u.unlockPagesAt)
	b.at(func() { b.as = phoneAt })
	p := b.open(br, t, b.device, phoneScreen, true)
	p.visit("/")
	var code string
	b.at(func() { code = u.codeOf(u.nigar) })
	p.typeCode("", code)
	p.waitFor(openUntil, "the phone to open")

	// hold holds back Borte's answers until the test lets each through, and
	// stops the page's timers, so the checks are the test's own.
	hold := func() {
		p.mark()
		p.must(p.eval(`(() => {
			for (let i = setInterval(() => {}, 1e6); i > 0; i--) clearInterval(i);
			const real = window.fetch;
			window.borteTestHeld = [];
			window.borteTestAsked = 0;
			window.fetch = async (...a) => {
				window.borteTestAsked++;
				const r = await real(...a);
				await new Promise((go) => window.borteTestHeld.push(go));
				return r;
			};
		})()`, nil))
	}
	back := func() { p.must(p.eval(`document.dispatchEvent(new Event("visibilitychange"))`, nil)) }
	held := func() { t.Helper(); p.waitFor(`window.borteTestHeld.length === 1`, "a check on its way") }
	answer := func() { p.must(p.eval(`window.borteTestHeld.shift()()`, nil)) }
	asked := func(want string, when string) {
		t.Helper()
		time.Sleep(300 * time.Millisecond)
		if got := p.text(`window.borteTestAsked`, true); got != want || !p.marked() {
			t.Fatalf("%s: %s checks, want %s, or the page loaded anew", when, got, want)
		}
	}

	// Come back to three times during one check: one more, and no third.
	hold()
	back()
	held()
	back()
	back()
	back()
	asked("1", "during the check")
	answer()
	held()
	asked("2", "once it was answered")
	answer()
	asked("2", "once the second was answered")

	// Locked after the first answer, under a digit she was typing: the
	// page knows it has changed, and waits, also when she comes back while
	// the answer that says so is on its way.
	p.click("[data-again]")
	p.click("[data-way-app]")
	p.fill("#unlock-code .code input", 0, "4")
	back()
	held()
	var open []netwire.PeerInfo
	b.at(func() { open = slices.Clone(u.peers); u.lockAll() })
	back()
	answer()
	held()
	back()
	answer()
	asked("4", "locked under the digit she was typing")
	back()
	asked("4", "coming back to a page that knows it has changed")

	// The digit gone, coming back shows the phone locked.
	p.must(p.eval(`(() => { const e = document.querySelector("#unlock-code .code input"); e.value = "";
		e.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`, new(bool)))
	back()
	p.reloaded(5*time.Second, "the phone locked")
	p.waitFor(`document.querySelector("h1")?.textContent === "Unlock your places"`, "the page to say the phone is locked")

	// Open again after the first answer, with nothing in the way.
	hold()
	back()
	held()
	b.at(func() { copy(u.peers, open) })
	back()
	answer()
	held()
	answer()
	p.reloaded(5*time.Second, "the phone open again")
	p.waitFor(openUntil, "the page to say the phone is open")
	p.calm()
}

// TestBrowserAPageKeepsUpWithTheGate: Nigar's open phone page shows it
// locked once an admin locks it, but not while she is typing a code to
// unlock again; Leyla's People page shows a device borte-netd took, once she
// closes the dialog she had open, and by itself within 15 seconds. The
// pages loading anew are no clicks: with nothing done for 15 minutes,
// Leyla's open page goes to the sign-in page.
func TestBrowserAPageKeepsUpWithTheGate(t *testing.T) {
	br := startBrowser(t)

	u := newUnlockLab(t)
	b := browse(t, u.lab, u.unlockPagesAt)
	b.at(func() { b.as = phoneAt; u.lockAll() })
	p := b.open(br, t, b.device, phoneScreen, true)
	p.visit("/")
	var code string
	b.at(func() { code = u.codeOf(u.nigar) })
	p.typeCode("", code)
	p.waitFor(openUntil, "the phone to open")
	p.click("[data-again]")
	p.click("[data-way-app]")
	p.fill("#unlock-code .code input", 0, "4")
	p.mark()
	b.at(func() { u.lockAll() })
	p.lookNow()
	if !p.marked() {
		t.Fatal("the page loaded anew under the digit she was typing")
	}
	p.must(p.eval(`(() => { const e = document.querySelector("#unlock-code .code input"); e.value = "";
		e.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`, new(bool)))
	p.lookNow()
	p.reloaded(5*time.Second, "the phone locked")
	p.waitFor(`document.querySelector("h1")?.textContent === "Unlock your places"`, "the page to say the phone is locked")
	p.calm()

	l := newLab(t)
	a := browse(t, l, nil)
	q := a.open(br, t, a.admin, laptopScreen, false)
	q.visit("/sign-in")
	a.at(func() { code = l.code("Leyla Aliyeva") })
	q.typeCode("form[data-sign-in]", code)
	q.at("/")
	q.visit("/people")
	var clicked time.Time
	a.at(func() { clicked = a.now })

	// A dialog open: the page waits for it to close.
	q.click("[data-open-person]")
	q.waitFor(`document.querySelector('[data-dialog="person"]').checkVisibility()`, "the person dialog")
	q.mark()
	a.at(func() { l.enrol(device(40, 0)) })
	q.lookNow()
	if !q.marked() {
		t.Fatal("the page loaded anew under an open dialog")
	}
	q.press("Escape")
	q.lookNow()
	q.reloaded(5*time.Second, "the dialog closed")
	holds(t, q.text("document.body.innerHTML", true), "10.77.0.40")

	// Nothing done: the page checks by itself every 15 seconds.
	q.mark()
	a.at(func() { l.enrol(device(40, 0), device(41, 0)) })
	q.reloaded(20*time.Second, "the page's own check")
	holds(t, q.text("document.body.innerHTML", true), "10.77.0.41")

	// Loading anew is no click: eight minutes on, the page loads anew for a
	// change, and seven minutes after that, 15 after her last click, the
	// session ends and the page goes to the sign-in page.
	q.mark()
	a.at(func() { l.now = clicked.Add(8 * time.Minute); l.enrol(device(40, 0), device(41, 0), device(42, 0)) })
	q.lookNow()
	q.reloaded(5*time.Second, "a third device")
	q.at("/people")
	a.at(func() { l.now = clicked.Add(session.Idle) })
	q.lookNow()
	q.at("/sign-in")
	q.calm()
}
