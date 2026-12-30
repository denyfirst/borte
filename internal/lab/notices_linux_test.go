//go:build linux

package lab

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/qrcode"
)

// Root turns the gate's notices on, tries them, and turns them off again
// ([ADR 0016]). borte, borte-notice, borted and systemd are the gate's own.
// Telegram and the mail server are the lab's, on an address of the
// documentation: /etc/hosts leads their names there, and borte-notice trusts
// the lab's CA.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md

const (
	telegramName = "api.telegram.org"
	mailName     = "mail.example.org"
	botToken     = "12345:AAexample-token-of-the-lab-000123456"
	mailUser     = "gate@example.org"
	mailPassword = "a mail password of the lab"
	chatName     = "Leyla Aliyeva"
)

// tellers is what Borte writes notices to, and GitHub beside it.
type tellers struct {
	hub  hub
	mu   sync.Mutex
	sent string   // what a phone sent the bot
	got  []string // each notice that came, by its way
}

func (w *tellers) add(notice string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.got = append(w.got, notice)
}

// heard is what came since heard was asked last.
func (w *tellers) heard() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	got := w.got
	w.got = nil
	return got
}

// press has a phone open the link from the QR code and press Start.
func (w *tellers) press(t *testing.T, link string) {
	t.Helper()
	code, ok := strings.CutPrefix(link, "https://t.me/example_gate_bot?start=")
	if !ok || len(code) != 22 {
		t.Fatalf("the phone's link is %s", link)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sent = "/start " + code
}

// ServeHTTP is Telegram's side of a bot.
func (w *tellers) ServeHTTP(out http.ResponseWriter, r *http.Request) {
	method, known := strings.CutPrefix(r.URL.Path, "/bot"+botToken+"/")
	var ask struct {
		Timeout int    `json:"timeout"`
		Chat    int64  `json:"chat_id"`
		Text    string `json:"text"`
	}
	if !known || json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&ask) != nil {
		out.WriteHeader(http.StatusUnauthorized)
		return
	}
	var result any
	switch method {
	case "getMe":
		result = map[string]any{"id": 12345, "is_bot": true, "username": "example_gate_bot"}
	case "getUpdates":
		result = []any{}
		for end := time.Now().Add(time.Duration(ask.Timeout) * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			w.mu.Lock()
			sent := w.sent
			w.mu.Unlock()
			if sent != "" {
				result = []any{map[string]any{"update_id": 1, "message": map[string]any{"text": sent,
					"chat": map[string]any{"id": 77, "type": "private", "first_name": "Leyla", "last_name": "Aliyeva"}}}}
				break
			}
		}
	case "sendMessage":
		if ask.Chat != 77 {
			out.WriteHeader(http.StatusForbidden)
			return
		}
		w.add("Telegram: " + ask.Text)
		result = map[string]any{"message_id": 1}
	}
	_ = json.NewEncoder(out).Encode(map[string]any{"ok": true, "result": result})
}

// mail is a mail server's side of one connection. It takes a message only
// from the account it knows.
func (w *tellers) mail(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	in := bufio.NewReader(c)
	say := func(line string) { _, _ = io.WriteString(c, line+"\r\n") }
	known := base64.StdEncoding.EncodeToString([]byte("\x00" + mailUser + "\x00" + mailPassword))
	var to []string
	signedIn, letter, reading := false, strings.Builder{}, false
	say("220 " + mailName)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case reading && line == ".":
			reading = false
			_, body, _ := strings.Cut(letter.String(), "\r\n\r\n")
			text, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
			if err != nil {
				say("554 no")
				return
			}
			w.add("Mail to " + strings.Join(to, " and ") + ": " + strings.ReplaceAll(string(text), "\r\n", "\n"))
			say("250 taken")
		case reading:
			letter.WriteString(line + "\r\n")
		case strings.HasPrefix(line, "EHLO "):
			say("250-" + mailName)
			say("250 AUTH PLAIN")
		case line == "AUTH PLAIN "+known:
			signedIn = true
			say("235 welcome")
		case strings.HasPrefix(line, "AUTH "):
			say("535 no such account")
		case line == "QUIT":
			say("221 bye")
			return
		case !signedIn:
			say("530 sign in first")
		case strings.HasPrefix(line, "RCPT TO:<"):
			to = append(to, strings.TrimSuffix(strings.TrimPrefix(line, "RCPT TO:<"), ">"))
			say("250 yes")
		case line == "DATA":
			reading = true
			say("354 go on")
		default:
			say("250 yes")
		}
	}
}

// tellers puts Telegram and a mail server on the internet, where borte-notice
// finds them until the test ends.
func (s *site) tellers(t *testing.T) *tellers {
	t.Helper()
	w := &tellers{}
	there, here := netip.MustParsePrefix("203.0.113.82/30"), netip.MustParsePrefix("203.0.113.81/30")
	internet := newNS(t, "internet")
	cable(t, s.gate, "lab-internet", []netip.Prefix{here}, internet, "eth0", []netip.Prefix{there})
	internet.route(t, defaultRoute, here.Addr(), "eth0")
	named := []string{telegramName, mailName, gitHubName, storeName}
	roots, files := certificates(t, named...)
	listen := func(port string, files ...[2]string) net.Listener {
		t.Helper()
		var pairs []tls.Certificate
		for _, f := range files {
			pair, err := tls.LoadX509KeyPair(f[0], f[1])
			if err != nil {
				t.Fatal(err)
			}
			pairs = append(pairs, pair)
		}
		var l net.Listener
		if err := internet.in(func() (err error) {
			l, err = net.Listen("tcp4", net.JoinHostPort(there.Addr().String(), port))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return tls.NewListener(l, &tls.Config{Certificates: pairs, MinVersion: tls.VersionTLS13}) // each name gets its own
	}
	sites := http.NewServeMux()
	sites.Handle(telegramName+"/", w)
	sites.Handle(gitHubName+"/", &w.hub)
	sites.Handle(storeName+"/", &w.hub)
	telegram := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: sites}
	web, post := listen("443", files[0], files[2], files[3]), listen("465", files[1])
	go func() { _ = telegram.Serve(web) }()
	go func() {
		for {
			c, err := post.Accept()
			if err != nil {
				return
			}
			go w.mail(c)
		}
	}()
	t.Cleanup(func() { _ = errors.Join(telegram.Close(), post.Close()) })

	const ca = "/etc/lab-internet-ca.pem"
	dropIns := []string{"/etc/systemd/system/borte-notice.service.d", "/etc/systemd/system/borte-updates.service.d"}
	hosts, err := os.ReadFile("/etc/hosts")
	if err != nil {
		t.Fatal(err)
	}
	reload := func() error { return exec.Command("systemctl", "daemon-reload").Run() }
	t.Cleanup(func() {
		if err := errors.Join(os.WriteFile("/etc/hosts", hosts, 0o644), os.Remove(ca), os.RemoveAll(dropIns[0]), os.RemoveAll(dropIns[1]), reload()); err != nil { // #nosec G306 -- everybody reads it.
			t.Error(err)
		}
	})
	names := "\n" + there.Addr().String() + " " + strings.Join(named, " ") + "\n"
	if err := errors.Join(
		os.WriteFile("/etc/hosts", append(slices.Clone(hosts), names...), 0o644), // #nosec G306 -- everybody reads it.
		os.WriteFile(ca, []byte(roots), 0o644)); err != nil {                     // #nosec G306 -- everybody may read it.
		t.Fatal(err)
	}
	for _, d := range dropIns {
		if err := errors.Join(os.MkdirAll(d, 0o755), // #nosec G301 -- as systemd's others are.
			os.WriteFile(d+"/lab.conf", []byte("[Service]\nEnvironment=SSL_CERT_FILE="+ca+"\n"), 0o644)); err != nil { // #nosec G306 -- as systemd's others are.
			t.Fatal(err)
		}
	}
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	return w
}

// noticesOnAndOff is root at the gate's terminal, on a gate whose notices are
// off. laptop is an admin's.
func (s *site) noticesOnAndOff(t *testing.T, laptop *phone, w *tellers) {
	t.Helper()
	const (
		first = "borte · " + gateName + "\n\nNotices from this gate come here.\n\nThey hold no link and never ask for a code. One that does is not from Borte."
		again = "borte · " + gateName + "\n\nThis is a test: notices from this gate come here.\n\nThey hold no link and never ask for a code. One that does is not from Borte."
		both  = "Mail to it@example.org and oncall@example.org: "
	)
	files := map[string]string{"/etc/credstore.encrypted/borte-notice.telegram": botToken, "/etc/credstore.encrypted/borte-notice.mail": mailPassword}
	came := func(when string, want ...string) {
		t.Helper()
		got := w.heard()
		if !slices.EqualFunc(got, want, strings.HasPrefix) {
			t.Errorf("%s these came: %q, not %q", when, got, want)
		}
	}
	units := func(when string, on bool) {
		t.Helper()
		for _, unit := range []string{"borte-notice.socket", "borte-notice-root.socket"} {
			for _, is := range []string{"is-active", "is-enabled"} {
				if got := exec.Command("systemctl", is, "--quiet", unit).Run() == nil; got != on { // #nosec G204 -- one of four.
					t.Errorf("%s: systemctl %s %s: %t", when, is, unit, got)
				}
			}
		}
		if on {
			return
		}
		if exec.Command("systemctl", "is-active", "--quiet", "borte-notice.service").Run() == nil {
			t.Errorf("%s: borte-notice runs on", when)
		}
		for file := range files {
			if _, err := os.Lstat(file); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s: %s is there: %v", when, file, err)
			}
		}
	}

	// Root leaves while Telegram waits for the chat, and nothing is on.
	left := types(t, "notices", "--telegram")
	left.until("Bot token (not shown as you type): ")
	left.answer(botToken)
	left.until("waiting for Start")
	left.answer("\x03")
	left.until("cancelled: nothing changed")
	<-left.over
	if err := left.cmd.Wait(); err == nil {
		t.Error("borte says that what root cancelled went well")
	}
	units("after root left", false)

	// A token Telegram does not know, then the bot's. The phone reads the
	// code off the terminal.
	c := types(t, "notices", "--telegram")
	c.until("Bot token (not shown as you type): ")
	c.answer("54321:" + strings.Repeat("x", 35))
	c.until("Bot token (not shown as you type): ")
	c.answer(botToken)
	link, err := qrcode.ReadTerminal(c.until("waiting for Start"))
	if err != nil {
		t.Fatalf("the QR code on the terminal: %v", err)
	}
	w.press(t, string(link))
	c.until(chatName + " pressed it. Send the notices there? Type yes: ")
	came("before root's yes")
	c.answer("yes")
	c.until("Notices are on.")
	c.done()
	came("after root's yes", "Telegram: "+first)

	m := types(t, "notices", "--mail")
	for _, a := range [][2]string{{"Mail server", mailName}, {"Port", ""}, {"User name", mailUser}, {"Password", mailPassword}, {"from the address", ""}, {"And go to", "it@example.org oncall@example.org"}} {
		m.until(a[0])
		m.until(": ")
		m.answer(a[1])
	}
	m.until("Notices are on.")
	m.done()
	came("after root's mail account", both+first)
	for what, seen := range map[string]string{"the token": c.seen.String(), "the password": m.seen.String()} {
		if strings.Contains(seen, botToken) || strings.Contains(seen, mailPassword) {
			t.Errorf("%s is on root's terminal", what)
		}
	}

	// borte-notice comes back by itself, as after a boot, and has both, however
	// often it has to.
	units("with notices on", true)
	for file, secret := range files {
		if text, err := os.ReadFile(file); err != nil || strings.Contains(string(text), secret) || len(text) == 0 { // #nosec G304 -- one of two.
			t.Errorf("%s: %d bytes, %v, or the secret as it is", file, len(text), err)
		}
	}
	// Something happens on the gate meanwhile. Nobody asks for its notice.
	codes := types(t, "admin", "codes", adminName)
	codes.until("Enter: they are written down.")
	happened := time.Now()
	codes.answer("")
	codes.done()
	for range 8 { // more often than systemd starts a unit in ten seconds, unless told
		if said, err := exec.Command("systemctl", "stop", "borte-notice.service").CombinedOutput(); err != nil {
			t.Fatalf("borte-notice does not stop: %v, %s", err, said)
		}
		if said := borte(t, "notices"); !strings.Contains(said, "\n  By Telegram to "+chatName+"\n  By mail to it@example.org and 1 more\n") {
			t.Fatalf("with both on: %s", said)
		}
	}
	if said, want := borte(t, "notices", "--test"), "By Telegram to "+chatName+": It arrived.\nBy mail to it@example.org and 1 more: It arrived.\n"; said != want {
		t.Errorf("a test says %q, not %q", said, want)
	}
	came("after a test", "Telegram: "+again, both+again)
	const news = "borte · " + gateName + "\n\nAn admin got new recovery codes.\n\nWas it one of you? The audit log says who, and from which device."
	var told []string
	for len(told) < 2 && time.Since(happened) < 90*time.Second {
		time.Sleep(500 * time.Millisecond)
		told = append(told, w.heard()...)
	}
	slices.Sort(told) // the two go out side by side
	if want := []string{both + news, "Telegram: " + news}; !slices.EqualFunc(told, want, strings.HasPrefix) {
		t.Errorf("an admin got new codes, and these came: %q, not %q", told, want)
	}
	if after := time.Since(happened); after < 50*time.Second {
		t.Errorf("a notice came after %v, before what came with it could join it", after)
	}
	// The gate's page has it too, in the same words, a moment after it left.
	card := func(title string, says ...string) {
		t.Helper()
		var page string
		for range 10 {
			if _, page = laptop.open(t, "https://"+gateName+"/gate"); strings.Contains(page, title) {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		_, page, _ = strings.Cut(page, `<section class="section" id="notices">`)
		page, _, _ = strings.Cut(page, "</section>")
		for _, s := range append(says, title) {
			if !strings.Contains(page, s) {
				t.Errorf("the gate's page does not say %q of its notices:\n%s", s, page)
			}
		}
		if strings.Contains(page, botToken) || strings.Contains(page, mailPassword) {
			t.Error("the gate's page holds a secret")
		}
	}
	card("<h3>Last notice ", "borte · "+gateName+"</p>", "An admin got new recovery codes.</p>", "Telegram: "+chatName+"</span>", "it@example.org and 1 more</span>")

	// Mail ends alone, and then the rest. Nothing is left of either.
	borte(t, "notices", "--off", "--mail")
	if said := borte(t, "notices"); !strings.Contains(said, "By Telegram to "+chatName) || strings.Contains(said, "By mail") {
		t.Errorf("with mail off again: %s", said)
	}
	borte(t, "notices", "--off")
	units("with notices off again", false)
	came("while they were turned off")
	card("<h3>Off</h3>", "sudo borte notices --telegram")

	log, err := exec.Command("journalctl", "-u", "borte-notice", "-u", "borted", "--no-pager", "-o", "cat").Output()
	if err != nil || len(log) == 0 || strings.Contains(string(log), botToken) || strings.Contains(string(log), mailPassword) {
		t.Errorf("the journal, of %d bytes (%v), or a secret in it", len(log), err)
	}
	for line := range strings.Lines(string(log)) {
		// A warning may come while borte-notice is stopped above.
		if strings.Contains(line, "level=ERROR") && strings.Contains(line, "part=notices") {
			t.Errorf("borted could not tell what it had to: %s", line)
		}
	}
	_, page := laptop.open(t, "https://"+gateName+"/audit")
	at := len(page)
	for _, said := range []string{"on notices by Telegram, to " + chatName, "on notices by mail, to it@example.org and 1 more", "off notices by mail", "off notices by Telegram"} {
		i := strings.Index(page, "<strong>Root</strong> turned "+said+".") // the newest is on top
		if i < 0 || i > at {
			t.Fatalf("the audit log does not say, in its place: Root turned %s.", said)
		}
		at = i
	}
}
