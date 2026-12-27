package pages

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// The TestBrowser tests drive the pages in a real Chromium-family browser
// through its DevTools protocol, with its virtual authenticator, as ADR
// 0011 asks. They run when BORTE_BROWSER names the browser's program
// (Chrome, Chromium or Edge) and are skipped otherwise; CI runs them in
// the runner's Chrome and fails if any is skipped.

// browserHost is where the browser finds the pages: Chromium resolves any
// name under localhost to this computer and counts it as secure, so
// passkeys and the pages' secure cookie work there as on the gate's name.
const browserHost = "gate.localhost"

// browserLab serves a lab's pages to the browser: the admin pages as
// Leyla's admin device, and the unlock page, if served, as the device as
// says. One request is served at a time; the test changes the lab only
// under the same lock, in at.
type browserLab struct {
	*lab
	mu     sync.Mutex
	as     netip.Addr
	admin  string // the admin pages' origin
	device string // the unlock page's origin, if served
}

// browse serves l's pages to a browser; unlockPages, if not nil, builds
// the unlock page at a host and origin.
func browse(t *testing.T, l *lab, unlockPages func(host, origin string) http.Handler) *browserLab {
	t.Helper()
	b := &browserLab{lab: l}
	var adminLn net.Listener
	adminLn, b.admin = listenFor(t)
	b.serveOn(adminLn, l.adminPagesAt(browserHost, b.admin), func() netip.Addr { return leylaAt })
	if unlockPages != nil {
		var deviceLn net.Listener
		deviceLn, b.device = listenFor(t)
		b.serveOn(deviceLn, unlockPages(browserHost, b.device), func() netip.Addr { return b.as })
	}
	return b
}

func listenFor(t *testing.T) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln, fmt.Sprintf("http://%s:%d", browserHost, ln.Addr().(*net.TCPAddr).Port)
}

// serveOn serves h on ln, each request as if it came over the tunnel from
// the device from says, to the pages' name over TLS, as borted sees it.
func (b *browserLab) serveOn(ln net.Listener, h http.Handler, from func() netip.Addr) {
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		r.TLS, r.Host = &tls.ConnectionState{ServerName: browserHost}, browserHost
		r.RemoteAddr = netip.AddrPortFrom(from(), 51234).String()
		h.ServeHTTP(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	b.t.Cleanup(func() { _ = srv.Close() })
}

// at changes the lab between requests.
func (b *browserLab) at(change func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	change()
}

// startsAgain has borted start again, as the pages see it: the challenges
// forget names go with the old process, and each page's state changes, so
// a page drawn before loads anew.
func (b *browserLab) startsAgain(forget func()) {
	b.t.Helper()
	var was [16]byte
	b.at(func() { was = boot; boot[0]++; forget() })
	b.t.Cleanup(func() { b.at(func() { boot = was }) })
}

// audited waits until the audit log says say, as the pages write it.
func (b *browserLab) audited(say string) {
	b.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		found := false
		var newest []string
		b.at(func() {
			for _, r := range b.audit() {
				found = found || strings.Contains(r.Say, say)
				if len(newest) < 4 {
					newest = append(newest, r.Say)
				}
			}
		})
		if found {
			return
		}
		if time.Now().After(deadline) {
			b.t.Fatalf("the audit log does not say %q; its newest say:\n%s", say, strings.Join(newest, "\n"))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// browser is one Chromium-family browser, driven over its DevTools
// protocol.
type browser struct {
	t       *testing.T
	ws      *websocket.Conn
	exited  chan error
	closed  chan struct{} // the connection ended
	mu      sync.Mutex
	next    int64
	waiting map[int64]chan cdpAnswer
	// troubles is what each tab's console said went wrong: uncaught
	// exceptions and errors, but not failed requests, which the pages
	// answer on purpose.
	troubles map[string][]string
	// ordinary has a tab open in the profile itself, which keeps files on
	// the disk, and not in a private window of its own.
	ordinary bool
}

type cdpCall struct {
	ID        int64  `json:"id"`
	Method    string `json:"method"`
	Params    any    `json:"params,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
}

type cdpAnswer struct {
	ID        int64           `json:"id"`
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params"`
	SessionID string          `json:"sessionId"`
	Result    json.RawMessage `json:"result"`
	Error     *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// journal is what the browser wrote.
type journal struct {
	mu   sync.Mutex
	text []byte
}

func (j *journal) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.text = append(j.text, p...)
	return len(p), nil
}

func (j *journal) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return string(j.text)
}

// startBrowser starts the browser BORTE_BROWSER names, headless, with a
// profile of its own, or skips the test when it names none.
// With flags, it gets those too.
func startBrowser(t *testing.T, flags ...string) *browser {
	t.Helper()
	program := os.Getenv("BORTE_BROWSER")
	if program == "" {
		t.Skip("BORTE_BROWSER names no browser to drive")
	}
	profile, out := t.TempDir(), &journal{}
	// The browser reaches only these pages: no first-run, sync, updates or
	// other calls of its own.
	cmd := exec.Command(program, "--headless=new", "--remote-debugging-port=0", "--remote-allow-origins=http://127.0.0.1",
		"--user-data-dir="+profile, "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
		"--disable-component-update", "--disable-default-apps", "--disable-extensions", "--disable-sync",
		"--password-store=basic", "--use-mock-keychain")
	cmd.Args = append(append(cmd.Args, flags...), "about:blank")
	// The browser's own processes may outlive it for a moment, longer on a
	// busy computer, and Windows removes no file one of them holds open. They
	// write to a pipe, so Wait ends when the last of them has: they hold no
	// file of the test's then.
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, out, time.Minute
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	b := &browser{t: t, exited: make(chan error, 1), closed: make(chan struct{}), waiting: map[int64]chan cdpAnswer{}, troubles: map[string][]string{}}
	go func() { b.exited <- cmd.Wait() }()
	t.Cleanup(func() {
		if b.ws != nil {
			_ = b.call("", "Browser.close", nil, nil)
			_ = b.ws.Close()
		}
		select {
		case <-b.exited:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-b.exited
		}
	})
	// The browser writes the port it chose, and its own address, once it
	// listens.
	var port []string
	for deadline := time.Now().Add(30 * time.Second); ; {
		if got, err := os.ReadFile(filepath.Join(profile, "DevToolsActivePort")); err == nil {
			if port = strings.Fields(string(got)); len(port) == 2 {
				break
			}
		}
		select {
		case err := <-b.exited:
			b.exited <- err
			t.Fatalf("the browser ended: %v\n%s", err, out)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the browser did not listen\n%s", out)
		}
		time.Sleep(50 * time.Millisecond)
	}
	ws, err := websocket.Dial("ws://127.0.0.1:"+port[0]+port[1], "", "http://127.0.0.1")
	if err != nil {
		t.Fatalf("the browser's DevTools: %v\n%s", err, out)
	}
	b.ws = ws
	go b.read()
	return b
}

// read takes each message the browser sends: an answer to a call, or an
// event, of which it keeps what went wrong.
func (b *browser) read() {
	defer close(b.closed)
	for {
		var raw []byte
		if err := websocket.Message.Receive(b.ws, &raw); err != nil {
			return
		}
		var m cdpAnswer
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		if m.ID != 0 {
			b.mu.Lock()
			ch := b.waiting[m.ID]
			delete(b.waiting, m.ID)
			b.mu.Unlock()
			if ch != nil {
				ch <- m
			}
			continue
		}
		if trouble := troubleIn(m); trouble != "" {
			b.mu.Lock()
			b.troubles[m.SessionID] = append(b.troubles[m.SessionID], trouble)
			b.mu.Unlock()
		}
	}
}

// troubleIn is what an event says went wrong on a page, if anything.
func troubleIn(m cdpAnswer) string {
	switch m.Method {
	case "Runtime.exceptionThrown":
		var e struct {
			Details struct {
				Text      string `json:"text"`
				Exception struct {
					Description string `json:"description"`
				} `json:"exception"`
			} `json:"exceptionDetails"`
		}
		_ = json.Unmarshal(m.Params, &e)
		return "uncaught: " + e.Details.Text + " " + e.Details.Exception.Description
	case "Runtime.consoleAPICalled":
		var e struct {
			Type string            `json:"type"`
			Args []json.RawMessage `json:"args"`
		}
		_ = json.Unmarshal(m.Params, &e)
		if e.Type == "error" {
			return fmt.Sprintf("console.error: %s", e.Args)
		}
	case "Log.entryAdded":
		var e struct {
			Entry struct {
				Level  string `json:"level"`
				Source string `json:"source"`
				Text   string `json:"text"`
			} `json:"entry"`
		}
		_ = json.Unmarshal(m.Params, &e)
		if e.Entry.Level == "error" && e.Entry.Source != "network" {
			return e.Entry.Source + ": " + e.Entry.Text
		}
	}
	return ""
}

// call sends method to the browser, or to the tab session names, and reads
// its result into out.
func (b *browser) call(session, method string, params, out any) error {
	b.mu.Lock()
	b.next++
	id, ch := b.next, make(chan cdpAnswer, 1)
	b.waiting[id] = ch
	b.mu.Unlock()
	msg, err := json.Marshal(cdpCall{ID: id, Method: method, Params: params, SessionID: session})
	if err != nil {
		return err
	}
	if err := websocket.Message.Send(b.ws, string(msg)); err != nil {
		return err
	}
	select {
	case m := <-ch:
		if m.Error != nil {
			return fmt.Errorf("%s: %s", method, m.Error.Message)
		}
		if out != nil {
			return json.Unmarshal(m.Result, out)
		}
		return nil
	case <-b.closed:
		return fmt.Errorf("%s: the browser closed", method)
	case <-time.After(30 * time.Second):
		return fmt.Errorf("%s: no answer", method)
	}
}

// tab is one page in a browser context of its own, with its own cookies.
type tab struct {
	t       *testing.T
	b       *browser
	session string
	base    string
	auth    string // the virtual authenticator's ID, if it has one
	// clock is the gate's time, which the page's clock tells, off by skew,
	// from the next page it loads; nil leaves the page's clock alone.
	clock func() time.Time
	skew  time.Duration
	shim  string // the script that sets the page's clock, once added
	// safari is set by likeSafari: the tab asks for a passkey only inside a
	// tap, as Safari does.
	safari bool
}

// open opens a tab on base for the lab's pages, whose clock tells the
// lab's time, as a device's and the gate's agree.
func (b *browserLab) open(br *browser, t *testing.T, base string, s screen, passkeys bool) *tab {
	t.Helper()
	p := br.open(t, base, s, passkeys)
	p.clock = func() (now time.Time) {
		b.at(func() { now = b.now })
		return now
	}
	return p
}

// setClock makes each page the tab loads from now on tell the gate's time,
// off by the tab's skew, ticking from there.
func (p *tab) setClock() {
	p.t.Helper()
	if p.clock == nil {
		return
	}
	// The last script added sets the clock: each starts from the browser's
	// own Date, so one the browser still keeps does no harm.
	if p.shim != "" {
		_ = p.b.call(p.session, "Page.removeScriptToEvaluateOnNewDocument", map[string]any{"identifier": p.shim}, nil)
	}
	shift := p.clock().Add(p.skew).UnixMilli() - time.Now().UnixMilli()
	var added struct {
		ID string `json:"identifier"`
	}
	p.do("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": fmt.Sprintf(`(() => {
		const own = Symbol.for("borte-test-own-date");
		const Real = (globalThis[own] ??= Date), shift = %d;
		globalThis.Date = class extends Real {
			constructor(...a) { if (a.length) super(...a); else super(Real.now() + shift); }
			static now() { return Real.now() + shift; }
		};
	})();`, shift)}, &added)
	p.shim = added.ID
}

// screen is a tab's size, wide as a laptop's or narrow as a phone's.
type screen struct {
	width, height int
	phone         bool
}

var (
	laptopScreen = screen{1280, 900, false}
	phoneScreen  = screen{390, 844, true}
)

// open opens a tab on base, of size s. With passkeys, Chromium's virtual
// authenticator is in it, a platform one that checks the user, as a phone's
// or a laptop's; without, the tab has no WebAuthn at all, as a browser
// that does not offer passkeys.
func (b *browser) open(t *testing.T, base string, s screen, passkeys bool) *tab {
	t.Helper()
	p := &tab{t: t, b: b, base: base}
	where := map[string]any{"url": "about:blank"}
	if !b.ordinary {
		var context struct {
			ID string `json:"browserContextId"`
		}
		p.must(b.call("", "Target.createBrowserContext", map[string]any{"disposeOnDetach": true}, &context))
		where["browserContextId"] = context.ID
	}
	var target struct {
		ID string `json:"targetId"`
	}
	p.must(b.call("", "Target.createTarget", where, &target))
	var attached struct {
		Session string `json:"sessionId"`
	}
	p.must(b.call("", "Target.attachToTarget", map[string]any{"targetId": target.ID, "flatten": true}, &attached))
	p.session = attached.Session
	for _, domain := range []string{"Page.enable", "Runtime.enable", "Log.enable"} {
		p.do(domain, nil, nil)
	}
	p.do("Emulation.setDeviceMetricsOverride", map[string]any{"width": s.width, "height": s.height, "deviceScaleFactor": 1, "mobile": s.phone}, nil)
	if !passkeys {
		p.do("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": "delete window.PublicKeyCredential;"}, nil)
		return p
	}
	p.do("WebAuthn.enable", map[string]any{"enableUI": false}, nil)
	var auth struct {
		ID string `json:"authenticatorId"`
	}
	p.do("WebAuthn.addVirtualAuthenticator", map[string]any{"options": map[string]any{
		"protocol": "ctap2", "transport": "internal", "hasResidentKey": true, "hasUserVerification": true,
		"isUserVerified": true, "automaticPresenceSimulation": true}}, &auth)
	p.auth = auth.ID
	return p
}

func (p *tab) must(err error) {
	p.t.Helper()
	if err != nil {
		p.t.Fatal(err)
	}
}

func (p *tab) do(method string, params, out any) {
	p.t.Helper()
	p.must(p.b.call(p.session, method, params, out))
}

// eval runs js in the page and reads what it returns into out.
func (p *tab) eval(js string, out any) error {
	var r struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	if err := p.b.call(p.session, "Runtime.evaluate", map[string]any{"expression": js, "returnByValue": true, "awaitPromise": true}, &r); err != nil {
		return err
	}
	if r.Exception != nil {
		return errors.New(r.Exception.Text)
	}
	if out == nil || len(r.Result.Value) == 0 {
		return nil
	}
	return json.Unmarshal(r.Result.Value, out)
}

// quoted is s as a JavaScript string.
func quoted(s string) string {
	q, _ := json.Marshal(s)
	return string(q)
}

// visit opens path and waits for its page to load.
func (p *tab) visit(path string) {
	p.t.Helper()
	p.setClock()
	// A page that loads anew after a click, as once a device is unlocked, may
	// do so just now. Its own loading then ends this one, so ask again.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		var nav struct {
			Error string `json:"errorText"`
		}
		p.do("Page.navigate", map[string]any{"url": p.base + path}, &nav)
		if nav.Error == "" {
			break
		}
		if nav.Error != "net::ERR_ABORTED" || time.Now().After(deadline) {
			p.t.Fatalf("%s: %s", path, nav.Error)
		}
	}
	p.waitFor(`document.readyState === "complete"`, path+" to load")
}

// waitFor waits until cond, a JavaScript expression, holds on the page.
func (p *tab) waitFor(cond, what string) {
	p.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		var ok bool
		// While the page changes, the check may find no page to run in.
		if p.eval("Boolean("+cond+")", &ok) == nil && ok {
			return
		}
		if time.Now().After(deadline) {
			var says []string
			_ = p.eval(`[...document.querySelectorAll("[data-say], [data-passkey-say]")].map((e) => e.textContent.trim()).filter(Boolean)`, &says)
			p.b.mu.Lock()
			troubles := p.b.troubles[p.session]
			p.b.mu.Unlock()
			p.t.Fatalf("waited for %s; the page at %s says %q; its console %q", what, p.text("location.pathname", true), says, troubles)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// at waits until the page's path is path.
func (p *tab) at(path string) {
	p.t.Helper()
	p.waitFor(`location.pathname === `+quoted(path)+` && document.readyState === "complete"`, "the page "+path)
}

// text is the trimmed text of the first element sel finds, or "", or with
// expr, what the JavaScript sel says.
func (p *tab) text(sel string, expr bool) string {
	var s string
	if expr {
		_ = p.eval("String("+sel+")", &s)
		return s
	}
	_ = p.eval(`(document.querySelector(`+quoted(sel)+`)?.textContent ?? "").trim()`, &s)
	return s
}

// shown says whether the first element sel finds is on the screen.
func (p *tab) shown(sel string) bool {
	var ok bool
	_ = p.eval(`(() => { const e = document.querySelector(`+quoted(sel)+`); return Boolean(e) && e.checkVisibility({visibilityProperty: true}); })()`, &ok)
	return ok
}

// focused says whether the first element sel finds has the focus.
func (p *tab) focused(sel string) bool {
	var ok bool
	_ = p.eval(`document.activeElement === document.querySelector(`+quoted(sel)+`)`, &ok)
	return ok
}

// click clicks the middle of the first element sel finds, as a mouse does,
// once it stands still on the screen and nothing covers it there.
func (p *tab) click(sel string) {
	p.t.Helper()
	p.clickOn(sel, `document.querySelector(`+quoted(sel)+`)`)
}

// menu clicks sel in the menu, opening it first where a phone folds it.
func (p *tab) menu(sel string) {
	p.t.Helper()
	if !p.shown(sel) && p.shown("[data-menu-toggle]") {
		p.click("[data-menu-toggle]")
	}
	p.click(sel)
}

// clickOn clicks the element the JavaScript find finds, which is what.
func (p *tab) clickOn(what, find string) {
	p.t.Helper()
	if p.safari {
		// A person taps once the page is drawn, its challenges in hand.
		p.waitFor(`!window.__borteSafari || window.__borteSafari.pending === 0`, "the passkey challenges on their way")
	}
	var spot, last struct {
		X, Y float64
		Why  string
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		err := p.eval(`(async () => {
			await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
			const e = `+find+`;
			if (!e) return {why: "no such element"};
			if (!e.checkVisibility({visibilityProperty: true})) return {why: "not shown"};
			e.scrollIntoView({block: "center", inline: "center", behavior: "instant"});
			const r = e.getBoundingClientRect();
			const x = r.left + r.width / 2, y = r.top + r.height / 2;
			const top = document.elementFromPoint(x, y);
			if (!top || !(top === e || e.contains(top))) return {x, y, why: "covered by " + (top ? top.outerHTML.slice(0, 160) : "nothing")};
			return {x, y};
		})()`, &spot)
		if err == nil && spot.Why == "" && spot == last {
			break
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("clicking %s: %v %s", what, err, spot.Why)
		}
		last = spot
		time.Sleep(50 * time.Millisecond)
	}
	for _, kind := range []string{"mouseMoved", "mousePressed", "mouseReleased"} {
		p.do("Input.dispatchMouseEvent", map[string]any{"type": kind, "x": spot.X, "y": spot.Y, "button": "left", "clickCount": 1}, nil)
	}
}

// fill types text into the n-th element sel finds, as a keyboard does.
func (p *tab) fill(sel string, n int, text string) {
	p.t.Helper()
	p.waitFor(`document.querySelectorAll(`+quoted(sel)+`).length > `+fmt.Sprint(n), sel+" to type into")
	var ok bool
	p.must(p.eval(`(() => { const e = document.querySelectorAll(`+quoted(sel)+`)[`+fmt.Sprint(n)+`]; e.focus(); e.select?.(); return document.activeElement === e; })()`, &ok))
	if !ok {
		p.t.Fatalf("%s %d takes no focus", sel, n)
	}
	p.do("Input.insertText", map[string]any{"text": text}, nil)
}

// typeCode types code into the six boxes inside sel, one digit in each,
// choosing "App code" first where a passkey is offered beside it, as a
// person would: until then the boxes are shut away.
func (p *tab) typeCode(sel, code string) {
	p.t.Helper()
	app := strings.TrimSpace(sel + " [data-way-app]")
	var shut bool
	p.must(p.eval(`(() => { const a = document.querySelector(`+quoted(app)+`);
		return !!a && a.checkVisibility() && a.getAttribute("aria-expanded") !== "true"; })()`, &shut))
	if shut {
		p.click(app)
		if !p.focused(sel + " .code input") {
			p.t.Fatalf("choosing the code in %q leaves its first box without focus", sel)
		}
	}
	for i, d := range code {
		p.fill(sel+" .code input", i, string(d))
	}
}

// press presses one key, as Escape.
func (p *tab) press(key string) {
	p.t.Helper()
	for _, kind := range []string{"keyDown", "keyUp"} {
		p.do("Input.dispatchKeyEvent", map[string]any{"type": kind, "key": key, "code": key, "windowsVirtualKeyCode": map[string]int{"Escape": 27}[key]}, nil)
	}
}

// held is how many passkeys the tab's authenticator holds.
func (p *tab) held() int {
	p.t.Helper()
	var got struct {
		Credentials []struct {
			Resident bool `json:"isResidentCredential"`
		} `json:"credentials"`
	}
	p.do("WebAuthn.getCredentials", map[string]any{"authenticatorId": p.auth}, &got)
	for _, c := range got.Credentials {
		if !c.Resident {
			p.t.Fatal("a passkey the authenticator does not keep as one")
		}
	}
	return len(got.Credentials)
}

// calm fails the test if the page said anything went wrong.
func (p *tab) calm() {
	p.t.Helper()
	p.b.mu.Lock()
	defer p.b.mu.Unlock()
	if got := p.b.troubles[p.session]; len(got) != 0 {
		p.t.Fatalf("the page said:\n%s", strings.Join(got, "\n"))
	}
}

// likeSafari makes the tab ask for a passkey as Safari does, from its next
// page on: a call to navigator.credentials made outside a person's tap or
// key, as one after a request to Borte in between, is refused at once
// with NotAllowedError, and nothing is asked. window.__borteSafari counts
// the challenges asked for, by path, and those on their way, until their
// answers are read; refuse set refuses every call, as a browser that will
// not open its prompt at all. The tab keeps the timeout each call gave the
// browser, across pages, in sessionStorage "borte-test-timeouts".
func (p *tab) likeSafari() {
	p.t.Helper()
	p.safari = true
	p.do("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": `(() => {
		const s = (window.__borteSafari = { refuse: false, pending: 0, begins: {}, refused: 0 });
		const c = navigator.credentials;
		if (!c) return;
		const taps = ["click", "keydown", "keyup", "mouseup", "pointerup", "touchend"];
		for (const name of ["get", "create"]) {
			const real = c[name].bind(c);
			c[name] = (o) => {
				const e = window.event;
				const kept = JSON.parse(sessionStorage.getItem("borte-test-timeouts") || "[]");
				sessionStorage.setItem("borte-test-timeouts", JSON.stringify([...kept, name + " " + o.publicKey.timeout]));
				if (s.refuse || !e || !e.isTrusted || !taps.includes(e.type)) {
					s.refused++;
					return Promise.reject(new DOMException("User gesture is not detected.", "NotAllowedError"));
				}
				return real(o);
			};
		}
		const real = window.fetch.bind(window);
		window.fetch = (input, init) => {
			const path = new URL(input instanceof Request ? input.url : String(input), location.href).pathname;
			if (!path.endsWith("/begin")) return real(input, init);
			s.begins[path] = (s.begins[path] || 0) + 1;
			s.pending++;
			return real(input, init).then((res) => {
				const json = res.json.bind(res);
				res.json = () => json().finally(() => s.pending--);
				return res;
			}, (err) => {
				s.pending--;
				throw err;
			});
		};
	})();`}, nil)
}
