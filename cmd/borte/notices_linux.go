//go:build linux

package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/denyfirst/borte/internal/hostname"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/notice"
	"github.com/denyfirst/borte/internal/noticewire"
	"github.com/denyfirst/borte/internal/qrcode"
	"github.com/denyfirst/borte/internal/rootwire"
	"github.com/denyfirst/borte/internal/seqpacket"
)

const (
	// askNoticeWait is how long root's terminal waits for borte-notice to
	// reach a service: it bounds that to two minutes itself, and may have to
	// start first.
	askNoticeWait = 3 * time.Minute
	// joinFor is how long the one-time code is good, and againAfter the pause
	// after Telegram did not answer in that time, which may happen joinSlips
	// times in a row.
	joinFor    = 10 * time.Minute
	againAfter = 5 * time.Second
	joinSlips  = 5
)

// What still works somewhere else once Borte forgot its secret.
const (
	botStays     = "The Telegram bot Borte wrote with is still there: delete it with @BotFather."
	accountStays = "The mail account Borte wrote with still works: change its password at the mail server."
)

// notices turns Borte's notices on and off ([ADR 0016]). Root types a bot's
// token or a mail account in the terminal, and it goes to borte-notice on
// root's own socket and to systemd-creds, which seals it for borte-notice
// alone. borted hears that a channel was turned on, and where it leads.
//
// [ADR 0016]: https://github.com/denyfirst/borte/blob/main/docs/adr/0016-notices.md
type notices struct {
	gate string // its name, which every notice begins with
	top  string // the credentials are below it: "/" on a gate
	// The tests stand in for these.
	systemctl func(args ...string) error
	seal      func(name string, settings []byte) (string, error)
	ask       func(noticewire.Request, <-chan os.Signal) (noticewire.Reply, error)
	borted    asker
	secret    func(in *console, w io.Writer, prompt string, d time.Duration) (string, waited, error)
	joinFor   time.Duration
	again     time.Duration
}

// noticeCredential is the name a channel's settings are kept under, and where.
func noticeCredential(c notice.Channel) (name, path string) {
	if c == notice.Telegram {
		return install.TelegramCredential, install.TelegramPath
	}
	return install.MailCredential, install.MailPath
}

func runNotices(c command, stdout io.Writer) error {
	turnOn := c.channel != 0 && !c.off
	if turnOn && (!isTerminal(os.Stdin) || !isTerminal(os.Stdout)) {
		return errors.New("notices are turned on on a terminal: the bot's token or the mail password is typed there, and never taken from a file or a pipe")
	}
	if turnOn || c.off {
		lock, err := takeLock(setupLock)
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	s, err := loadSettings()
	if err != nil {
		return err
	}
	systemctl, err := program("systemctl")
	if err != nil {
		return err
	}
	creds, err := program("systemd-creds")
	if err != nil {
		return err
	}
	n := &notices{gate: s.Name, top: "/", borted: askRoot, secret: secretLine, joinFor: joinFor, again: againAfter,
		systemctl: func(args ...string) error { return run(systemctl, args...) },
		seal: func(name string, settings []byte) (string, error) {
			return encrypt(creds, name, settings, "what notices go with")
		},
		ask: func(req noticewire.Request, stop <-chan os.Signal) (noticewire.Reply, error) {
			wait := askNoticeWait
			if req.Verb == noticewire.State { // it asks nobody else
				wait = askRootWait
			}
			return askNotice(install.NoticeRootSocket, req, wait, stop)
		}}
	switch {
	case c.off:
		// It takes a second, and half of it helps nobody.
		signal.Ignore(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		return n.turnOff(stdout, c.channel)
	case c.try:
		return n.test(stdout)
	case !turnOn:
		return n.show(stdout)
	}
	in := newConsole()
	defer in.close()
	return n.turnOn(stdout, in, c.channel)
}

// askNotice asks borte-notice on root's socket at path, and waits for its one
// answer. A signal on stop leaves, which ends what borte-notice does for it.
func askNotice(path string, req noticewire.Request, wait time.Duration, stop <-chan os.Signal) (noticewire.Reply, error) {
	msg, err := noticewire.Encode(req)
	if err != nil {
		return noticewire.Reply{}, err
	}
	defer clear(msg)
	c, err := dialRoot("borte-notice", path)
	if err != nil {
		return noticewire.Reply{}, err
	}
	defer c.Close()
	deadline := time.Now().Add(wait)
	if err := seqpacket.Write(c, msg, deadline); err != nil {
		return noticewire.Reply{}, fmt.Errorf("asking borte-notice: %w", err)
	}
	type read struct {
		data []byte
		err  error
	}
	got := make(chan read, 1)
	go func() {
		data, err := seqpacket.Read(c, noticewire.MaxMessage, deadline)
		got <- read{data, err}
	}()
	select {
	case <-stop:
		return noticewire.Reply{}, stopped(waitCancelled)
	case r := <-got:
		if r.err != nil {
			return noticewire.Reply{}, errors.New("borte-notice did not answer. See: journalctl -u borte-notice")
		}
		reply, err := noticewire.DecodeReply(req.Verb, r.data)
		if err != nil {
			return noticewire.Reply{}, errors.New("borte-notice's answer is not one borte understands: are borte and borte-notice the same version?")
		}
		return reply, nil
	}
}

// isOn says whether root turned a channel on: only then do borte-notice's
// sockets come at every boot.
func (n *notices) isOn() bool {
	return n.systemctl("is-enabled", "--quiet", install.NoticeSocketUnit) == nil
}

// state is what each channel that is on is called; "" is one that is off.
func (n *notices) state() (map[notice.Channel]string, error) {
	if !n.isOn() {
		return nil, nil
	}
	r, err := n.ask(noticewire.Request{Verb: noticewire.State}, nil)
	return map[notice.Channel]string{notice.Telegram: r.Telegram, notice.Mail: r.Mail}, err
}

// turnOn has root give a channel's settings, and keeps them once their first
// message was taken. borte-notice's sockets are there for it from here on; on
// a gate without notices they go again unless a channel is on at the end.
func (n *notices) turnOn(w io.Writer, in *console, c notice.Channel) (err error) {
	// The audit log has to say it, so borted answers before anything is typed.
	if _, err := n.borted(rootwire.Request{Verb: rootwire.AdminList}); err != nil {
		return err
	}
	on := n.isOn()
	defer func() {
		if !on {
			if e := n.stop("stop"); e != nil {
				err = fmt.Errorf("%w\nborte-notice was not stopped again: %w", err, e)
			}
		}
	}()
	if err := n.systemctl(append([]string{"start"}, install.NoticeSockets...)...); err != nil {
		return err
	}
	settings, called, err := n.settings(w, in, c)
	if err != nil {
		return err
	}
	defer clear(settings)
	if err := n.keep(c, settings, called); err != nil {
		return fmt.Errorf("%w\nThe first message arrived, but the settings were not kept: nothing changed", err)
	}
	on = true
	if _, err := n.borted(rootwire.Request{Verb: rootwire.NoticeNote, Note: rootwire.NoteNoticesOn, Channel: c, Name: called}); err != nil {
		return fmt.Errorf("notices by %s are on, but the audit log does not say so: %w", c, err)
	}
	fmt.Fprintf(w, "\nNotices are on. %s\n\nTry them with:   sudo borte notices --test\nTurn them off:   sudo borte notices --off\n", notice.Never)
	return nil
}

// settings has root give a channel's, tries them, and returns them as they are
// kept, and what the channel is called.
func (n *notices) settings(w io.Writer, in *console, c notice.Channel) (settings []byte, called string, err error) {
	how, who := "on Telegram", "Telegram"
	if c == notice.Mail {
		how, who = "by mail", "Every mail server on the way"
	}
	fmt.Fprintf(w, "Notices tell you %s when somebody joins or is closed out, and when this gate needs you.\n"+
		"They hold no name, no address and no place. %s can read them, and sees\nthat this gate is %s.\n\n", how, who, n.gate)
	if c == notice.Mail {
		return n.mail(w, in)
	}
	return n.telegram(w, in)
}

// tried sends the first message with settings that are not kept yet.
func (n *notices) tried(in *console, c notice.Channel, settings []byte) (notice.Result, error) {
	r, err := n.ask(noticewire.Request{Verb: noticewire.Try, Channel: c, Settings: settings}, in.stop)
	return r.Result, err
}

// telegram has root give a bot's token and connect one chat to it.
func (n *notices) telegram(w io.Writer, in *console) ([]byte, string, error) {
	fmt.Fprint(w, "In Telegram, write /newbot to @BotFather and answer its two questions. It gives you a token.\n")
	b, err := n.bot(w, in)
	if err != nil {
		return nil, "", err
	}
	if err := n.join(w, in, &b); err != nil {
		return nil, "", err
	}
	settings, err := b.Keep()
	if err != nil {
		return nil, "", err
	}
	r, err := n.tried(in, notice.Telegram, settings)
	if err != nil {
		return nil, "", err
	}
	if r != notice.Sent {
		return nil, "", errors.New(r.Say(notice.Telegram) + " Nothing changed")
	}
	fmt.Fprintf(w, "The first one is there: %q\n", notice.Hello(n.gate).Lines[0].Text)
	return settings, b.Called(), nil
}

// bot reads a token with the terminal's echo off, and asks Telegram whose it
// is.
func (n *notices) bot(w io.Writer, in *console) (notice.Bot, error) {
	for range codeTries {
		line, got, err := n.secret(in, w, "Bot token (not shown as you type): ", writeFor)
		if err != nil {
			return notice.Bot{}, err
		}
		if got != waitScanned {
			return notice.Bot{}, stopped(got)
		}
		token := strings.TrimSpace(line)
		if !notice.ValidToken(token) {
			fmt.Fprintln(w, "That is not a bot's token: @BotFather writes one as a number, a colon and a row of letters and digits.")
			continue
		}
		r, err := n.ask(noticewire.Request{Verb: noticewire.Find, Token: token}, in.stop)
		switch {
		case err != nil:
			return notice.Bot{}, err
		case r.Result == notice.Sent:
			fmt.Fprintf(w, "   Telegram knows it: @%s\n\n", r.Bot)
			return notice.Bot{Token: token, Name: r.Bot}, nil
		case r.Result != notice.SignInRefused:
			return notice.Bot{}, errors.New(r.Result.Say(notice.Telegram) + " Nothing changed")
		}
		fmt.Fprintln(w, r.Result.Say(notice.Telegram))
	}
	return notice.Bot{}, errors.New("no token was taken: nothing changed")
}

// join shows the one-time code that connects a chat to b, waits for the chat
// that sends it, and has root say yes to it by its name.
func (n *notices) join(w io.Writer, in *console, b *notice.Bot) error {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return err
	}
	code := noticewire.Code(base64.RawURLEncoding.EncodeToString(random))
	link := "https://t.me/" + b.Name + "?start=" + string(code)
	rows, err := qrcode.Encode([]byte(link), qrcode.L)
	if err != nil {
		return err
	}
	fmt.Fprint(w, codeScreen(w, "Connect Telegram", rows, painted(w, strong, "Scan this code with the phone's CAMERA")+", and press Start in Telegram. It is good\nonce, for ten minutes.\n\n"))
	fmt.Fprintf(w, "Or open this link:\n    %s\nFor a group instead, open this one and choose the group:\n    https://t.me/%s?startgroup=%s\n\n   waiting for Start\n", link, b.Name, code)

	slips := 0
	for deadline := time.Now().Add(n.joinFor); time.Now().Before(deadline) && b.Chat == 0; {
		r, err := n.ask(noticewire.Request{Verb: noticewire.Join, Token: b.Token, Code: code}, in.stop)
		switch {
		case err != nil:
			return err
		case r.Result == notice.Sent:
			b.Chat, b.Title = r.Chat, r.Title
			slips = 0
		case (r.Result == notice.Unreachable || r.Result == notice.Busy) && slips < joinSlips:
			slips++
			select {
			case <-in.stop:
				return stopped(waitCancelled)
			case <-time.After(n.again):
			}
		default:
			return errors.New(r.Result.Say(notice.Telegram) + " Nothing changed")
		}
	}
	if b.Chat == 0 {
		return errors.New("nobody pressed Start in time: nothing changed")
	}

	// A yes typed before the name was on the screen is not one to it.
	in.forget()
	if b.Chat < 0 {
		fmt.Fprintf(w, "The group %s has it.", b.Title)
	} else {
		fmt.Fprintf(w, "%s pressed it.", b.Title)
	}
	fmt.Fprint(w, " Send the notices there? Type yes: ")
	typed, got := in.line(writeFor)
	if got != waitScanned {
		fmt.Fprintln(w)
		return stopped(got)
	}
	if strings.TrimSpace(typed) != "yes" {
		return errors.New("you did not type yes: nothing changed")
	}
	return nil
}

// mail has root give a mail account and who gets the notices. When the mail
// server does not take the first one, root may change any answer; Enter keeps
// the one before.
func (n *notices) mail(w io.Writer, in *console) ([]byte, string, error) {
	fmt.Fprint(w, "Borte sends them through a mail server of yours that is on the internet. Give it a mail account of\n"+
		"its own there: this server keeps the password.\n\n")
	a := notice.Account{Port: 465}
	for range codeTries {
		if err := n.account(w, in, &a); err != nil {
			return nil, "", err
		}
		settings, err := a.Keep()
		if err != nil {
			return nil, "", err
		}
		fmt.Fprint(w, "   sending the first one\n")
		r, err := n.tried(in, notice.Mail, settings)
		if err != nil {
			return nil, "", err
		}
		if r == notice.Sent {
			fmt.Fprintf(w, "The mail server took the first one: %q\nSee that it came, and not as spam.\n", notice.Hello(n.gate).Lines[0].Text)
			return settings, a.Called(), nil
		}
		clear(settings)
		fmt.Fprintf(w, "\n%s\nLook over the answers. Enter keeps the one before.\n\n", r.Say(notice.Mail))
	}
	return nil, "", errors.New("the first one was not sent: nothing changed")
}

// account asks for each part of a mail account, and for the addresses. What a
// already has, Enter keeps.
func (n *notices) account(w io.Writer, in *console, a *notice.Account) (err error) {
	ask := func(hidden bool, prompt, was, wrong string, fits func(string) bool) string {
		if err == nil {
			was, err = n.asked(w, in, hidden, prompt, was, wrong, fits)
		}
		return was
	}
	a.Host = strings.ToLower(ask(false, "Mail server, such as mail.example.org", a.Host,
		"That is not a server's name. Its certificate has to hold for the name, so an address does not do.",
		func(s string) bool { return hostname.Valid(strings.ToLower(s)) }))
	port := ask(false, "Port, 465 or 587", strconv.Itoa(int(a.Port)), "Borte sends mail by 465 or 587 alone: both are encrypted.",
		func(s string) bool { return s == "465" || s == "587" })
	a.Port = 465
	if port == "587" {
		a.Port = 587
	}
	a.User = ask(false, "User name", a.User, "That is no user name a mail server takes.", notice.ValidSecret)
	a.Password = ask(true, "Password", a.Password, "That is no password a mail server takes.", notice.ValidSecret)
	if a.From == "" && notice.ValidMail(bare(a.User)) {
		a.From = bare(a.User) // most accounts are called by their address
	}
	a.From = bare(ask(false, "Notices come from the address", a.From, "That is not one mail address, such as gate@example.org.",
		func(s string) bool { return notice.ValidMail(bare(s)) }))
	a.To = addresses(ask(false, "And go to, up to ten addresses with spaces between", strings.Join(a.To, " "),
		"Those are not one to ten mail addresses, each named once, such as it@example.org.",
		func(s string) bool { return notice.ValidRecipients(addresses(s)) }))
	return err
}

// asked asks until the answer fits, and returns it. Enter gives was again. A
// hidden answer is typed with the terminal's echo off, and never shown.
func (n *notices) asked(w io.Writer, in *console, hidden bool, prompt, was, wrong string, fits func(string) bool) (string, error) {
	switch {
	case hidden && was != "":
		prompt += " (not shown as you type; Enter: the one before)"
	case hidden:
		prompt += " (not shown as you type)"
	case was != "":
		prompt += " (Enter: " + was + ")"
	}
	for range codeTries {
		var line string
		var got waited
		if hidden {
			var err error
			if line, got, err = n.secret(in, w, prompt+": ", writeFor); err != nil {
				return "", err
			}
		} else {
			fmt.Fprint(w, prompt+": ")
			line, got = in.line(writeFor)
			line = strings.TrimSpace(line)
		}
		if got != waitScanned {
			fmt.Fprintln(w)
			return "", stopped(got)
		}
		if line == "" {
			line = was
		}
		if fits(line) {
			return line, nil
		}
		fmt.Fprintln(w, wrong)
	}
	return "", errors.New("no answer was taken: nothing changed")
}

// bare is a mail address with its domain in small letters, as Borte keeps it.
func bare(s string) string {
	box, domain, _ := strings.Cut(s, "@")
	return box + "@" + strings.ToLower(domain)
}

// addresses are the mail addresses in s, with spaces or commas between them.
func addresses(s string) []string {
	to := strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t,;", r) })
	for i := range to {
		to[i] = bare(to[i])
	}
	return to
}

// keep has systemd seal a channel's settings for borte-notice alone, and sees
// that borte-notice has them. When any of it fails, what was there before is
// back.
func (n *notices) keep(c notice.Channel, settings []byte, called string) (err error) {
	name, path := noticeCredential(c)
	sealed, err := n.seal(name, settings)
	if err != nil {
		return err
	}
	file := filepath.Join(n.top, filepath.FromSlash(path))
	was, err := os.ReadFile(file) // #nosec G304 -- one of two fixed paths, in root's own directory.
	had := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := credentialDir(filepath.Dir(file)); err != nil {
		return err
	}
	defer func() {
		if err == nil {
			return
		}
		if had {
			err = errors.Join(err, n.write(path, strings.TrimSuffix(string(was), "\n")+"\n"))
		} else if e := os.Remove(file); !errors.Is(e, fs.ErrNotExist) {
			err = errors.Join(err, e)
		}
		if e := n.systemctl("try-restart", install.NoticeUnit); e != nil {
			err = errors.Join(err, e)
		}
	}()
	if err := n.write(path, sealed); err != nil {
		return err
	}
	// borte-notice reads its settings when it starts.
	if err := n.systemctl("try-restart", install.NoticeUnit); err != nil {
		return err
	}
	r, err := n.ask(noticewire.Request{Verb: noticewire.State}, nil)
	if err != nil {
		return err
	}
	if has := (map[notice.Channel]string{notice.Telegram: r.Telegram, notice.Mail: r.Mail})[c]; has != called {
		return errors.New("borte-notice does not have the new settings. See: journalctl -u borte-notice")
	}
	return n.systemctl(append([]string{"enable"}, install.NoticeSockets...)...)
}

// write puts what systemd sealed at path, for root alone to read.
func (n *notices) write(path, sealed string) error {
	return install.Write(n.top, []install.File{{Path: path, Owner: "root", Group: "root", Mode: 0o600, Content: sealed}}, rootIDs())
}

// stop ends borte-notice and its sockets with verb, "stop" or "disable".
func (n *notices) stop(verb string) error {
	args := []string{verb}
	if verb == "disable" {
		args = append(args, "--now")
	}
	return errors.Join(n.systemctl(append(args, install.NoticeSockets...)...), n.systemctl("stop", install.NoticeUnit))
}

// turnOff ends one channel, or both when only is 0, and forgets its settings.
// With none left borte-notice goes first, so nothing is sent from there on.
func (n *notices) turnOff(w io.Writer, only notice.Channel) error {
	var off, gone []notice.Channel // those to turn off, and those that are off then
	left := false
	for _, c := range []notice.Channel{notice.Telegram, notice.Mail} {
		_, path := noticeCredential(c)
		switch _, err := os.Lstat(filepath.Join(n.top, filepath.FromSlash(path))); {
		case errors.Is(err, fs.ErrNotExist):
			if only == 0 || c == only {
				gone = append(gone, c)
			}
		case err != nil:
			return err
		case only == 0 || c == only:
			off = append(off, c)
		default:
			left = true
		}
	}
	// Whatever fails, the rest is done: root said to forget the settings, and
	// the audit log hears of each that is gone.
	var errs, unsaid []error
	if !left {
		errs = append(errs, n.stop("disable"))
	}
	stays := ""
	for _, c := range off {
		_, path := noticeCredential(c)
		if err := os.Remove(filepath.Join(n.top, filepath.FromSlash(path))); err != nil {
			errs = append(errs, err)
			continue
		}
		if c == notice.Telegram {
			stays += botStays + "\n"
		} else {
			stays += accountStays + "\n"
		}
		gone = append(gone, c)
	}
	if left && len(off) > 0 {
		errs = append(errs, n.systemctl("try-restart", install.NoticeUnit))
	}
	// borted hears of it last, once borte-notice has them no more: it may ask
	// that one which channels are on. It hears of those that were off already
	// too, since it may have missed that.
	for _, c := range gone {
		if _, err := n.borted(rootwire.Request{Verb: rootwire.NoticeNote, Note: rootwire.NoteNoticesOff, Channel: c}); err != nil {
			unsaid = append(unsaid, fmt.Errorf("borted did not hear that notices by %s are off, so neither the audit log nor the gate's page says so. Run it again: %w", c, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return errors.Join(append(unsaid, fmt.Errorf("not all of it was turned off. Run it again: %w", err))...)
	}
	what := "Notices"
	if only != 0 {
		what = "Notices by " + only.String()
	}
	if len(off) == 0 {
		fmt.Fprintf(w, "%s are off already.\n", what)
		return errors.Join(unsaid...)
	}
	fmt.Fprintf(w, "%s are off, and Borte forgot what they went with.\n%s", what, stays)
	return errors.Join(unsaid...)
}

// test sends one more message by every channel that is on.
func (n *notices) test(w io.Writer) error {
	on, err := n.state()
	if err != nil {
		return err
	}
	tried, failed := 0, 0
	for _, c := range []notice.Channel{notice.Telegram, notice.Mail} {
		if on[c] == "" {
			continue
		}
		tried++
		fmt.Fprintf(w, "%s: ", place(c, on[c]))
		r, err := n.ask(noticewire.Request{Verb: noticewire.Test, Channel: c}, nil)
		if err != nil {
			fmt.Fprintln(w)
			return err
		}
		fmt.Fprintln(w, r.Result.Say(c))
		if !r.Result.Arrived() {
			failed++
		}
	}
	switch {
	case tried == 0:
		return errors.New("notices are off, so there is nothing to try. Turn them on: sudo borte notices --telegram, or --mail")
	case failed > 0:
		return errors.New("a test did not arrive. Give the settings again: sudo borte notices --telegram, or --mail")
	}
	return nil
}

// place is where a channel leads, in root's terminal.
func place(c notice.Channel, called string) string {
	if c == notice.Mail {
		return "By mail to " + called
	}
	return "By " + c.String() + " to " + called
}

// show says where notices go.
func (n *notices) show(w io.Writer) error {
	on, err := n.state()
	if err != nil {
		return err
	}
	if on[notice.Telegram] == "" && on[notice.Mail] == "" {
		fmt.Fprint(w, "Notices are off: nothing tells you when a device joins at night, or when a certificate cannot be renewed.\n\n"+
			"Turn them on:   sudo borte notices --telegram\n"+
			"Or by mail:     sudo borte notices --mail\n")
		return nil
	}
	fmt.Fprint(w, "Notices are on.\n\n")
	for _, c := range []notice.Channel{notice.Telegram, notice.Mail} {
		if on[c] != "" {
			fmt.Fprintf(w, "  %s\n", place(c, on[c]))
		}
	}
	fmt.Fprint(w, "\nTry them with:   sudo borte notices --test\n"+
		"Change them:     sudo borte notices --telegram, or --mail\n"+
		"Turn them off:   sudo borte notices --off\n")
	return nil
}
