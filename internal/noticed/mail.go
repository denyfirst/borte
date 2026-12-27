package noticed

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"mime/quotedprintable"
	"net/smtp"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/borte/internal/notice"
)

// foot is under every mail: how to tell a notice from one that only looks
// like it, and how to end them.
const foot = "Borte writes no link in a notice and never asks for a code. One that does is not from Borte. " +
	"Root turns notices off on the server: sudo borte notices --off"

// Mail sends t by the account's mail server. TLS comes first: from the first
// byte on 465, or by STARTTLS on 587, and a server that does not offer it is
// left before anything else is said. Only over TLS do the user name and the
// password go, and the message after them.
func (s *Sender) Mail(ctx context.Context, a notice.Account, t notice.Text) notice.Result {
	if !a.Valid() {
		return notice.Refused
	}
	ctx, cancel := context.WithTimeout(ctx, sendWait)
	defer cancel()
	conn, err := s.connect(ctx, a.Host, a.Port, maxHeard)
	if err != nil {
		return failed(err)
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	if conn.SetDeadline(end) != nil {
		return notice.Unreachable
	}
	// The context also ends when borte-notice does.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	secure := s.tls(a.Host, tls.VersionTLS12)
	if a.Port == 465 {
		over := tls.Client(conn, secure)
		if err := over.HandshakeContext(ctx); err != nil {
			return failed(err)
		}
		conn = over
	}
	c, err := smtp.NewClient(conn, a.Host)
	if err != nil {
		return answered(err, notice.Refused)
	}
	defer c.Close()
	// The name given here says nothing about the gate.
	if err := c.Hello("localhost"); err != nil {
		return answered(err, notice.Refused)
	}
	if a.Port == 587 {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return notice.NoTLS
		}
		if err := c.StartTLS(secure); err != nil {
			return answered(err, notice.NoTLS)
		}
	}
	// The lines above leave no other way here. This one stays, so that no
	// later change of them can lead a password past it.
	if state, ok := c.TLSConnectionState(); !ok || !state.HandshakeComplete {
		return notice.NoTLS
	}
	if ok, ways := c.Extension("AUTH"); !ok || !slices.Contains(strings.Fields(strings.ToUpper(ways)), "PLAIN") {
		return notice.NoPassword
	}
	if err := c.Auth(smtp.PlainAuth("", a.User, a.Password, a.Host)); err != nil {
		return answered(err, notice.SignInRefused)
	}
	if err := c.Mail(a.From); err != nil {
		return answered(err, notice.SenderRefused)
	}
	took, busy := 0, false
	for _, to := range a.To {
		switch r := answered(c.Rcpt(to), notice.RecipientRefused); r {
		case notice.Sent:
			took++
		case notice.RecipientRefused:
		case notice.Busy:
			busy = true
		default:
			return r
		}
	}
	if took == 0 {
		if busy {
			return notice.Busy
		}
		return notice.RecipientRefused
	}
	w, err := c.Data()
	if err != nil {
		return answered(err, notice.Refused)
	}
	if _, err := w.Write(letter(a, t, time.Now())); err != nil {
		return failed(err)
	}
	if err := w.Close(); err != nil {
		return answered(err, notice.Refused)
	}
	// The server has it. What it says to a goodbye changes nothing.
	_ = c.Quit()
	if took < len(a.To) {
		return notice.SentToSome
	}
	return notice.Sent
}

// answered says how a step ended: Sent when the server took it, Busy when it
// refused for now, lasting when it refused for good, and how the connection
// failed when there was no answer.
func answered(err error, lasting notice.Result) notice.Result {
	var reply *textproto.Error
	switch {
	case err == nil:
		return notice.Sent
	case !errors.As(err, &reply):
		return failed(err)
	case reply.Code/100 == 4:
		return notice.Busy
	case reply.Code/100 == 5:
		return lasting
	}
	return notice.Unreachable
}

// letter is t as a mail. Each address is bare and the subject is Borte's own
// words in ASCII, so nothing in the settings can add a header. Every address
// has a line of its own, and none is long.
func letter(a notice.Account, t notice.Text, now time.Time) []byte {
	var id [16]byte
	_, _ = rand.Read(id[:]) // never fails: it ends the program instead
	_, domain, _ := strings.Cut(a.From, "@")
	var b bytes.Buffer
	for _, h := range [][2]string{
		{"From", a.From},
		{"To", strings.Join(a.To, ",\r\n ")},
		{"Subject", t.Subject},
		{"Date", now.Format(time.RFC1123Z)},
		{"Message-ID", "<" + hex.EncodeToString(id[:]) + "@" + domain + ">"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Auto-Submitted", "auto-generated"},
	} {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")
	text := "borte · " + t.Gate + "\r\n"
	for _, l := range t.Lines {
		text += "\r\n" + l.Text + "\r\n"
	}
	q := quotedprintable.NewWriter(&b)
	_, _ = q.Write([]byte(text + "\r\n" + foot + "\r\n"))
	_ = q.Close()
	return b.Bytes()
}
