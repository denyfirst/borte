package noticed

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/outside"
)

// authority signs the certificates of one test's servers.
type authority struct {
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	roots *x509.CertPool
}

func newAuthority(t *testing.T) *authority {
	t.Helper()
	a := &authority{roots: x509.NewCertPool()}
	der, key := sign(t, nil, &x509.Certificate{Subject: pkix.Name{CommonName: "a test's authority"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign})
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	a.cert, a.key = cert, key
	a.roots.AddCert(cert)
	return a
}

// server makes a certificate for name.
func (a *authority) server(t *testing.T, name string) tls.Certificate {
	t.Helper()
	der, key := sign(t, a, &x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func sign(t *testing.T, by *authority, c *x509.Certificate) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c.SerialNumber, c.NotBefore, c.NotAfter = big.NewInt(time.Now().UnixNano()), time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	parent, signer := c, key
	if by != nil {
		parent, signer = by.cert, by.key
	}
	der, err := x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

// way takes a Sender's connections to the fakes on loopback, and notes each
// host and port it was asked for. Any other is not found.
type way struct {
	mu    sync.Mutex
	to    map[string]string
	asked []string
}

func (w *way) sender(roots *x509.CertPool) *Sender {
	return &Sender{roots: roots, dial: func(ctx context.Context, host string, port uint16, most int) (net.Conn, error) {
		at := net.JoinHostPort(host, strconv.Itoa(int(port)))
		w.mu.Lock()
		w.asked = append(w.asked, at)
		to, ok := w.to[at]
		w.mu.Unlock()
		if !ok {
			return nil, &net.DNSError{Name: host, IsNotFound: true}
		}
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", to)
		if err != nil {
			return nil, err
		}
		return outside.Bound(c, most), nil
	}}
}

func (w *way) asks() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.asked)
}

// call is one request a fake Telegram got.
type call struct {
	path string
	body map[string]any
}

// fakeTelegram answers each request with what answer returns.
type fakeTelegram struct {
	mu    sync.Mutex
	calls []call
}

func newFakeTelegram(t *testing.T, cert tls.Certificate, least uint16, answer http.HandlerFunc) (*fakeTelegram, string) {
	t.Helper()
	f := &fakeTelegram{}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		c := call{path: r.Method + " " + r.Host + r.URL.String()}
		_ = json.Unmarshal(raw, &c.body)
		f.mu.Lock()
		f.calls = append(f.calls, c)
		f.mu.Unlock()
		answer(w, r)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: least}
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // some tests want a handshake refused
	s.StartTLS()
	t.Cleanup(s.Close)
	return f, s.Listener.Addr().String()
}

func (f *fakeTelegram) got() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func says(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// fakeMail is a mail server that does what a test says, and notes what it was
// told. Its fields are set before it starts.
type fakeMail struct {
	cert     tls.Certificate
	first    bool              // TLS from the first byte, as on 465
	noTLS    bool              // STARTTLS is not offered
	ways     string            // what it says after AUTH
	replies  map[string]string // for a command, or for a recipient, in place of "250 ok"
	greeting string
	endless  bool // it greets without end

	mu    sync.Mutex
	said  []string
	data  string
	wrote int // of an endless greeting
}

func (f *fakeMail) start(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if f.ways == "" {
		f.ways = "LOGIN PLAIN"
	}
	if f.greeting == "" {
		f.greeting = "220 fake ESMTP"
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			f.serve(c)
		}
	}()
	t.Cleanup(func() { _ = l.Close(); <-done })
	return l.Addr().String()
}

func (f *fakeMail) note(s string) {
	f.mu.Lock()
	f.said = append(f.said, s)
	f.mu.Unlock()
}

func (f *fakeMail) heard() ([]string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.said), f.data
}

func (f *fakeMail) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	over := func() bool {
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}, MinVersion: tls.VersionTLS12})
		if s.Handshake() != nil {
			return false
		}
		c = s
		return true
	}
	secure := f.first
	if f.first && !over() {
		return
	}
	in := textproto.NewReader(bufio.NewReader(c))
	say := func(lines ...string) { _, _ = io.WriteString(c, strings.Join(lines, "\r\n")+"\r\n") }
	for f.endless {
		n, err := io.WriteString(c, "220-"+strings.Repeat("x", 500)+"\r\n")
		f.mu.Lock()
		f.wrote += n
		f.mu.Unlock()
		if err != nil {
			return
		}
	}
	say(f.greeting)
	for {
		line, err := in.ReadLine()
		if err != nil {
			return
		}
		verb, rest, _ := strings.Cut(line, " ")
		if secure {
			f.note("tls " + verb)
		} else {
			f.note(line)
		}
		key := verb
		if verb == "RCPT" {
			key = strings.TrimSuffix(strings.TrimPrefix(rest, "TO:<"), ">")
		}
		reply, set := f.replies[key]
		switch {
		case set && reply == "":
			return // the line goes dead
		case set:
			say(reply)
		case verb == "EHLO":
			lines := []string{"250-fake", "250-AUTH " + f.ways}
			if !secure && !f.noTLS {
				lines = append(lines, "250-STARTTLS")
			}
			say(append(lines, "250 8BITMIME")...)
		case verb == "STARTTLS":
			say("220 go on")
			if !over() {
				return
			}
			secure, in = true, textproto.NewReader(bufio.NewReader(c))
		case verb == "AUTH":
			who, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(rest, "PLAIN "))
			if string(who) != "\x00gate@example.org\x00pässword 1" {
				say("535 no")
				continue
			}
			say("235 welcome")
		case verb == "DATA":
			say("354 go on")
			data, err := in.ReadDotBytes()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.data = string(data)
			f.mu.Unlock()
			if end, set := f.replies["."]; set {
				say(end)
			} else {
				say("250 queued")
			}
		case verb == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}
