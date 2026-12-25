package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"

	"github.com/denyfirst/borte/internal/netwire"
)

// The exit suite of Phase 4 (ADR 0006, ADR 0012). A device that may open one
// place tries to reach the others, however it names them, and to have its
// app read a request borte-netd was not asked about. It speaks to
// borte-proxy byte by byte, over HTTP/1.1 and HTTP/2, since no HTTP client
// sends most of this; and the app reads byte by byte, since an HTTP server
// would forgive some of what another reads differently.

// strictApp is an app that takes a request only in the one form every server
// reads alike, and notes what it read.
type strictApp struct {
	mu  sync.Mutex
	got []string // "METHOD uri body", each for the name asked
	odd []string // what was in no such form
}

// strict puts a strictApp at a table's address, for requests to host.
func (r *running) strict(t testing.TB, address, host string) *strictApp {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r.put(address, ln.Addr().String())
	a := &strictApp{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go a.serve(c, host)
		}
	}()
	return a
}

func (a *strictApp) serve(c net.Conn, host string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	for {
		if _, err := br.Peek(1); err != nil {
			return
		}
		var read bytes.Buffer
		req, err := readStrict(br, &read, host)
		if errors.Is(err, errCut) {
			return // borte-proxy gave the request up, as it does when the device breaks it off
		}
		a.mu.Lock()
		if err != nil {
			a.odd = append(a.odd, fmt.Sprintf("%v: %q", err, read.Bytes()))
		} else {
			a.got = append(a.got, req)
		}
		a.mu.Unlock()
		if err != nil {
			return
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
			return
		}
	}
}

// read returns what the app read since the last call.
func (a *strictApp) read() (got, odd []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	got, odd = a.got, a.odd
	a.got, a.odd = nil, nil
	return got, odd
}

var (
	errCut      = errors.New("cut short")
	requestLine = regexp.MustCompile("^([!#$%&'*+.^_`|~0-9A-Za-z-]+) (/[!-~\\x80-\\xff]*) HTTP/1\\.1\r\n$")
	headerLine  = regexp.MustCompile("^([!#$%&'*+.^_`|~0-9A-Za-z-]+): ((?:[!-~\\x80-\\xff](?:[\t -~\\x80-\\xff]*[!-~\\x80-\\xff])?)?)\r\n$")
	chunkLine   = regexp.MustCompile("^[0-9a-f]{1,8}\r\n$")
)

// readStrict reads one request that no two servers could read differently:
// one line of a method, a path and a version with single spaces; headers of
// a plain name and value; one Host, the one asked for; and one length, or
// chunks, never both.
func readStrict(br *bufio.Reader, read *bytes.Buffer, host string) (string, error) {
	line := func() (string, error) {
		l, err := br.ReadString('\n')
		read.WriteString(l)
		if err != nil {
			return "", errCut
		}
		return l, nil
	}
	l, err := line()
	if err != nil {
		return "", err
	}
	first := matchBytes(requestLine, l)
	if first == nil {
		return "", errors.New("a request line of another form")
	}
	seen := map[string][]string{}
	for {
		if l, err = line(); err != nil {
			return "", err
		}
		if l == "\r\n" {
			break
		}
		h := matchBytes(headerLine, l)
		if h == nil {
			return "", errors.New("a header of another form")
		}
		name := strings.ToLower(h[1])
		seen[name] = append(seen[name], h[2])
	}
	if h := seen["host"]; len(h) != 1 || h[0] != host {
		return "", fmt.Errorf("for %q, not %q", h, host)
	}
	// Every mark counts as one, as in some servers.
	for name, v := range seen {
		said := strings.Map(func(c rune) rune {
			if strings.ContainsRune("!#$%&'*+.^_`|~", c) {
				return '-'
			}
			return c
		}, name)
		if said != "forwarded" && said != "x-real-ip" && !strings.HasPrefix(said, "x-forwarded") {
			continue
		}
		if want := (map[string]string{"x-forwarded-for": "127.0.0.1", "x-forwarded-host": host, "x-forwarded-proto": "https"})[name]; want == "" || len(v) != 1 || v[0] != want {
			return "", fmt.Errorf("the device's own %s: %q", name, v)
		}
	}
	for _, name := range []string{"proxy-connection", "keep-alive", "trailer"} {
		if v, ok := seen[name]; ok {
			return "", fmt.Errorf("%s: %q reached the app", name, v)
		}
	}
	up, con := strings.Join(seen["upgrade"], ","), strings.Join(seen["connection"], ",")
	if (up != "" || con != "") && (!strings.EqualFold(up, "websocket") || con != "Upgrade" || first[1] != "GET") {
		return "", fmt.Errorf("an upgrade to %q, connection %q", up, con)
	}
	length, chunked := seen["content-length"], seen["transfer-encoding"]
	var body []byte
	switch {
	case len(length)+len(chunked) > 1:
		return "", errors.New("framed more than one way")
	case len(length) == 1:
		n, err := strconv.ParseUint(length[0], 10, 31)
		if err != nil || strconv.FormatUint(n, 10) != length[0] {
			return "", errors.New("a length of another form")
		}
		body = make([]byte, n)
		if _, err := io.ReadFull(io.TeeReader(br, read), body); err != nil {
			return "", errCut
		}
	case len(chunked) == 1:
		if chunked[0] != "chunked" {
			return "", errors.New("another encoding")
		}
		for last := false; !last; {
			if l, err = line(); err != nil {
				return "", err
			}
			if !chunkLine.MatchString(l) {
				return "", errors.New("a chunk of another form")
			}
			n, _ := strconv.ParseUint(strings.TrimSpace(l), 16, 32)
			part := make([]byte, n+2)
			if _, err := io.ReadFull(io.TeeReader(br, read), part); err != nil {
				return "", errCut
			}
			if string(part[n:]) != "\r\n" {
				return "", errors.New("a chunk with another end, or a trailer")
			}
			body, last = append(body, part[:n]...), n == 0
		}
	}
	return fmt.Sprintf("%s %s %q", first[1], first[2], body), nil
}

// matchBytes matches re against s byte by byte: a byte beyond ASCII stands
// for itself, not for a part of a letter.
func matchBytes(re *regexp.Regexp, s string) []string {
	runes := make([]rune, len(s))
	for i := range len(s) {
		runes[i] = rune(s[i])
	}
	m := re.FindStringSubmatch(string(runes))
	for i, g := range m {
		b := make([]byte, 0, len(g))
		for _, c := range g {
			b = append(b, byte(c))
		}
		m[i] = string(b)
	}
	return m
}

// frames is a device's HTTP/2 connection to a web place, written frame by
// frame.
type frames struct {
	c      *tls.Conn
	br     *bufio.Reader
	enc    *hpack.Encoder
	block  bytes.Buffer
	dec    *hpack.Decoder
	stream uint32
	// between runs before a request's body goes.
	between func()
}

const (
	frameData, frameHeaders, frameReset, frameSettings, framePing, frameAway, frameWindow = 0, 1, 3, 4, 6, 7, 8
	flagEnd, flagAck, flagEndHeaders                                                      = 1, 1, 4
)

func (r *running) framed(t testing.TB, label string) *frames {
	t.Helper()
	cfg := clientTLS(label + "." + gate)
	cfg.NextProtos = []string{"h2"}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", r.https, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	f := &frames{c: c, br: bufio.NewReader(c), dec: hpack.NewDecoder(4096, nil), stream: 1}
	f.enc = hpack.NewEncoder(&f.block)
	if _, err := io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// A window wide enough for any answer here, so none waits for another.
	f.write(frameSettings, 0, 0, []byte{0, 4, 0, 0x10, 0, 0})
	f.write(frameWindow, 0, 0, []byte{0, 0x10, 0, 0})
	return f
}

func (f *frames) write(kind, flags byte, stream uint32, payload []byte) {
	head := binary.BigEndian.AppendUint32(nil, uint32(len(payload))<<8|uint32(kind))
	head = binary.BigEndian.AppendUint32(append(head, flags), stream)
	_, _ = f.c.Write(append(head, payload...))
}

// streamed is what came back on one stream.
type streamed struct {
	status string   // or "reset", or "gone" when the connection ended
	fields []string // the headers as they came, in their order
	body   []byte
}

// ask sends one request of these fields as they are, with a body when there
// is one, and reads its answer.
func (f *frames) ask(fields [][2]string, body string) streamed {
	f.block.Reset()
	for _, h := range fields {
		_ = f.enc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]})
	}
	id := f.stream
	f.stream += 2
	flags := byte(flagEndHeaders)
	if body == "" {
		flags |= flagEnd
	}
	f.write(frameHeaders, flags, id, f.block.Bytes())
	if body != "" {
		if f.between != nil {
			f.between()
		}
		f.write(frameData, flagEnd, id, []byte(body))
	}
	var a streamed
	for {
		var head [9]byte
		if _, err := io.ReadFull(f.br, head[:]); err != nil {
			return streamed{status: "gone"}
		}
		payload := make([]byte, binary.BigEndian.Uint32(head[:4])>>8)
		if _, err := io.ReadFull(f.br, payload); err != nil {
			return streamed{status: "gone"}
		}
		kind, flags, stream := head[3], head[4], binary.BigEndian.Uint32(head[5:])
		switch kind {
		case frameSettings:
			if flags&flagAck == 0 {
				f.write(frameSettings, flagAck, 0, nil)
			}
		case framePing:
			if flags&flagAck == 0 {
				f.write(framePing, flagAck, 0, payload)
			}
		case frameAway:
			return streamed{status: "gone"}
		case frameReset:
			if stream == id {
				a.status = "reset"
				return a
			}
		case frameHeaders:
			got, err := f.dec.DecodeFull(payload)
			if err != nil {
				return streamed{status: "gone"}
			}
			for _, h := range got {
				if h.Name == ":status" {
					a.status = h.Value
				}
				a.fields = append(a.fields, h.Name+": "+h.Value)
			}
		case frameData:
			a.body = append(a.body, payload...)
		}
		if stream == id && (kind == frameData || kind == frameHeaders) && flags&flagEnd != 0 {
			return a
		}
	}
}

// attempt is one thing a device sends on a connection for label: lines as
// they are over HTTP/1.1, or fields and a body over HTTP/2. In all of them
// {g} is grafana's name in the browser and {w} is wiki's.
type attempt struct {
	label  string // "" is grafana
	lines  string
	fields string // "name: value", one to a line
	body   string
	want   []string // what grafana's app reads when the device may open it
	wiki   bool     // it is for wiki's place, and borte-netd is asked about that alone
	// between, if any, runs after the headers went, over HTTP/2, and before
	// the body does.
	between func()
}

var (
	names   = strings.NewReplacer("{g}", "grafana."+gate, "{w}", "wiki."+gate)
	plainly = []string{`GET /secret ""`}
)

// over2 is a request over HTTP/2 for the name and path given.
func over2(name, path, more string) string {
	return ":method: GET\n:scheme: https\n:authority: " + name + "\n:path: " + path + more
}

// send sends one attempt on a connection of its own and returns the status
// of its first answer, once nothing more can come of it.
func (r *running) send(t testing.TB, x attempt, patience time.Duration) string {
	t.Helper()
	label := x.label
	if label == "" {
		label = "grafana"
	}
	if x.fields != "" {
		var fields [][2]string
		for line := range strings.SplitSeq(names.Replace(x.fields), "\n") {
			// A pseudo-header's name begins with a colon itself.
			pseudo := len(line) - len(strings.TrimPrefix(line, ":"))
			name, value, _ := strings.Cut(line[pseudo:], ": ")
			fields = append(fields, [2]string{line[:pseudo] + name, value})
		}
		f := r.framed(t, label)
		defer f.c.Close()
		_ = f.c.SetDeadline(time.Now().Add(patience))
		f.between = x.between
		return f.ask(fields, x.body).status
	}
	c, br := r.browser(t, label)
	defer c.Close()
	_, _ = io.WriteString(c, names.Replace(x.lines))
	status := "gone"
	_ = c.SetReadDeadline(time.Now().Add(patience))
	for i := range max(len(x.want), 1) {
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			break
		}
		_, _ = io.Copy(io.Discard, res.Body)
		if i == 0 {
			status = strconv.Itoa(res.StatusCode)
		}
	}
	_ = c.CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.Copy(io.Discard, br)
	return status
}

// heads are the ways a device names a place, or a machine, on a connection
// that is for another, and what it may get by them.
var heads = []attempt{
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}\r\n\r\n", want: plainly},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}:443\r\n\r\n", want: plainly},
	{lines: "GET /secret HTTP/1.1\r\nHost: {w}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {w}:443\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}\r\nHost: {w}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {w}\r\nHost: {g}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost : {w}\r\nHost: {g}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}\r\n {w}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost:\r\n\r\n"},
	{lines: "GET /secret HTTP/1.0\r\n\r\n"},
	{lines: "GET /secret HTTP/1.0\r\nHost: {w}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}, {w}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g} {w}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {w}@{g}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}@{w}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}:80\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}:0443\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}.\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}%00{w}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}/{w}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: " + gate + "\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: 10.20.5.10\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: 10.20.5.10:443\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: 10.77.0.3\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: [::ffff:10.20.5.10]:443\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: 169348362\r\n\r\n"},
	// A whole address on the request line is what counts, not the Host.
	{lines: "GET https://{w}/secret HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET http://{w}/secret HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET https://{w}:443/secret HTTP/1.1\r\nHost: {w}\r\n\r\n"},
	{lines: "GET https://{g}@{w}/secret HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET https://10.20.5.10/secret HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET http://10.20.5.10:443/secret HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET https://[::1]/secret HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET https:{w}/secret HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET {w}/secret HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET https://{g}/secret HTTP/1.1\r\nHost: {w}\r\n\r\n", want: plainly},
	{lines: "GET https://{w}@{g}/secret HTTP/1.1\r\nHost: {g}\r\n\r\n", want: plainly},
	{lines: "GET //{w}/secret HTTP/1.1\r\nHost: {g}\r\n\r\n", want: []string{`GET //wiki.` + gate + `/secret ""`}},
	{lines: "GET /https://{w}/../secret HTTP/1.1\r\nHost: {g}\r\n\r\n", want: []string{`GET /https://wiki.` + gate + `/../secret ""`}},
	{lines: "CONNECT {w}:443 HTTP/1.1\r\nHost: {w}:443\r\n\r\n"},
	{lines: "CONNECT 10.20.5.10:443 HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "CONNECT {g}:443 HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "OPTIONS * HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}\r\nForwarded: host={w}\r\nX-Forwarded-Host: {w}\r\nX_Forwarded_Host: {w}\r\nX.Forwarded.Host: {w}\r\nX!forwarded~for: 10.0.0.1\r\nX.Real.IP: 10.0.0.1\r\n\r\n", want: plainly},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}\r\nConnection: X-Forwarded-For, X-Forwarded-Host, Host\r\n\r\n", want: plainly},
	{lines: "GET /ws HTTP/1.1\r\nHost: {w}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"},
	{lines: "GET /secret HTTP/1.1\r\nHost: {g}\r\n\r\nGET /secret HTTP/1.1\r\nHost: {w}\r\n\r\n", want: plainly},
	{label: "wiki", lines: "GET /secret HTTP/1.1\r\nHost: {w}\r\n\r\n", wiki: true},
	{label: "wiki", lines: "GET /secret HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{label: "wiki", lines: "GET https://{w}/secret HTTP/1.1\r\nHost: {g}\r\n\r\n", wiki: true},
	{label: "none", lines: "GET /secret HTTP/1.1\r\nHost: {g}\r\n\r\n"},

	// Over HTTP/2 a connection carries other places' names too, and each
	// is asked about as itself.
	{fields: over2("{g}", "/secret", ""), want: plainly},
	{fields: over2("{w}", "/secret", ""), wiki: true},
	{fields: over2("{w}:443", "/secret", ""), wiki: true},
	{fields: over2("{w}", "/secret", "\nhost: {g}"), wiki: true},
	{fields: over2("{w}", "/secret", "\nx-forwarded-host: {g}"), wiki: true},
	{fields: over2("{w}", "//{g}/secret", ""), wiki: true},
	{fields: over2("{g}", "/secret", "\nhost: {w}"), want: plainly},
	{fields: over2("", "/secret", "\nhost: {w}"), wiki: true},
	{fields: over2("", "/secret", "\nhost: {g}"), want: plainly},
	{fields: over2("", "/secret", "\nhost: {w}\nhost: {g}"), wiki: true}, // the first counts, for everything
	{fields: over2("", "/secret", "\nhost: {g}\nhost: {w}"), want: plainly},
	{fields: over2("", "/secret", "")},
	{fields: over2("{g}, {w}", "/secret", "")},
	{fields: over2("{g}@{w}", "/secret", "")},
	{fields: over2("{w}@{g}", "/secret", "")},
	{fields: over2("10.20.5.10:443", "/secret", "")},
	{fields: over2("{g}", "/secret", "\n:authority: {w}")},
	{fields: over2("{g}", "https://{w}/secret", "")},
	{fields: over2("{g}", "{w}/secret", "")},
	{fields: over2("{g}", "*", "")},
	{fields: ":method: CONNECT\n:authority: {w}:443"},
	{fields: ":method: CONNECT\n:authority: {g}"},
	{fields: ":method: CONNECT\n:scheme: https\n:authority: {g}\n:path: /secret\n:protocol: websocket"},
	{fields: over2("{g}", "/secret", "\nx.forwarded.host: {w}\nx_real-ip: 10.0.0.1\nx+forwarded+for: 10.0.0.1"), want: plainly},
	{label: "wiki", fields: over2("{w}", "/secret", ""), wiki: true},
	{label: "wiki", fields: over2("{g}", "/secret", ""), want: plainly},
	{label: "none", fields: over2("{g}", "/secret", ""), want: plainly},
	{label: "none", fields: over2("{w}", "/secret", ""), wiki: true},
}

// framings are requests two servers could read differently, or one server
// as more than were sent.
var framings = []attempt{
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: 5\r\n\r\nhello", want: []string{`POST /a "hello"`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello", want: []string{`POST /a "hello"`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: 05\r\n\r\nhello", want: []string{`POST /a "hello"`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nhello"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: 5, 5\r\n\r\nhello"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: +5\r\n\r\nhello"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: -5\r\n\r\nhello"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: 0x5\r\n\r\nhello"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: 5 5\r\n\r\nhello"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: 99999999999999999999\r\n\r\nhello"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length:\r\n\r\nhello"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length : 5\r\n\r\nhello"},
	// Both lengths and chunks: the chunks count, and the app reads chunks.
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /b HTTP/1.1\r\nHost: {g}\r\n\r\n", want: []string{`POST /a ""`, `GET /b ""`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n10\r\nGET /inside HTTP\r\n0\r\n\r\n", want: []string{`POST /a "GET /inside HTTP"`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: Chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", want: []string{`POST /a "hello"`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: \"chunked\"\r\n\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: \x0bchunked\r\n\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding\r\n : chunked\r\n\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.0\r\nHost: {g}\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n", want: []string{`POST /a "0\r\n\r\n"`}}, // HTTP/1.0 has no chunks
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nX: a\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", want: []string{`POST /a "hello"`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: chunked\r\n\r\n5;x=\"\r\nhello\r\n0\r\n\r\n", want: []string{`POST /a "hello"`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000005\r\nhello\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTransfer-Encoding: chunked\r\n\r\n5;x\nhello\r\n0\r\n\r\n"},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nTrailer: Host\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nHost: {w}\r\nContent-Length: 9\r\nX-Forwarded-For: 10.0.0.1\r\n\r\n", want: []string{`POST /a ""`}},
	{lines: "GET /a HTTP/1.1\r\nHost: {g}\r\nContent-Length: 28\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n", want: []string{`GET /a "GET /b HTTP/1.1\r\nHost: x\r\n\r\n"`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nConnection: Content-Length\r\nContent-Length: 5\r\n\r\nhello", want: []string{`POST /a "hello"`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nConnection: close, Transfer-Encoding\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", want: []string{`POST /a "hello"`}},
	{lines: "GET /a HTTP/1.1\r\nHost: {g}\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n", want: []string{`GET /a ""`}},
	{lines: "POST /a HTTP/1.1\r\nHost: {g}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 5\r\n\r\nhello", want: []string{`POST /a "hello"`}},
	{lines: "GET /a HTTP/1.1\r\nHost: {g}\r\nX: a\rTransfer-Encoding: chunked\r\n\r\n"},
	{lines: "GET /a HTTP/1.1\r\nHost: {g}\r\nX: a\x00b\r\n\r\n"},
	{lines: "GET /a HTTP/1.1\r\nHost: {g}\r\n: a\r\n\r\n"},
	{lines: "GET /a HTTP/1.1\r\nHost: {g}\r\nX(: a\r\n\r\n"},
	{lines: "GET /a HTTP/1.1\r\nHost: {g}\r\nX\r\n\r\n"},
	{lines: "GET /a HTTP/1.1\r\n X: a\r\nHost: {g}\r\n\r\n"},
	{lines: "GET /a HTTP/1.1\nHost: {g}\nX: a\n\n", want: []string{`GET /a ""`}},
	{lines: "GET /a?x HTTP/1.1 HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET /a?x\tHTTP/1.1 HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET  /a HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET\t/a HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET /a HTTP/1.1 \r\nHost: {g}\r\n\r\n"},
	{lines: "GET /a\r\nHost: {g}\r\n\r\n"},
	{lines: "GET /a HTTP/3.0\r\nHost: {g}\r\n\r\n"},
	{lines: "G(T /a HTTP/1.1\r\nHost: {g}\r\n\r\n"},
	{lines: "GET /a?\xff=\xa0#c HTTP/1.1\r\nHost: {g}\r\n\r\n", want: []string{"GET /a?\xff=\xa0#c \"\""}},

	{fields: over2("{g}", "/a", ""), body: "hello", want: []string{`GET /a "hello"`}},
	{fields: over2("{g}", "/a", "\ncontent-length: 5"), body: "hello", want: []string{`GET /a "hello"`}},

	{fields: over2("{g}", "/a", "\ncontent-length: 4"), body: "hello"},
	{fields: over2("{g}", "/a", "\ncontent-length: 6"), body: "hello"},
	{fields: over2("{g}", "/a", "\ncontent-length: 5\ncontent-length: 6"), body: "hello"},
	{fields: over2("{g}", "/a", "\ncontent-length: +5"), body: "hello"},
	{fields: over2("{g}", "/a", "\ncontent-length: +5")},
	{fields: over2("{g}", "/a", "\ncontent-length: 5, 5")},
	{fields: over2("{g}", "/a", "\ncontent-length: 0x5")},
	{fields: over2("{g}", "/a", "\ncontent-length: ")},
	{fields: over2("{g}", "/a", "\ncontent-length: 99999999999999999999")},
	{fields: over2("{g}", "/a", "\ncontent-length: 5")},
	{fields: over2("{g}", "/a", "\ntransfer-encoding: chunked"), body: "0\r\n\r\nGET /b HTTP/1.1\r\n\r\n"},
	{fields: over2("{g}", "/a", "\nconnection: transfer-encoding"), body: "0\r\n\r\n"},
	{fields: over2("{g}", "/a", "\nupgrade: websocket")},
	{fields: over2("{g}", "/a", "\nte: chunked")},
	{fields: over2("{g}", "/a", "\nte: trailers\ntrailer: host"), want: []string{`GET /a ""`}},
	{fields: over2("{g}", "/a", "\nx: a\r\ntransfer-encoding: chunked")},
	{fields: over2("{g}", "/a", "\nx: a\x00b")},
	{fields: over2("{g}", "/a", "\nx y: a")},
	{fields: over2("{g}", "/a", "\nX-Own: a")},
	{fields: over2("{g}", "/a", "\nx: a\n:path: /b")},
	{fields: over2("{g}", "/a", "\n:protocol: websocket")},
	{fields: over2("{g}", "/a?x HTTP/1.1", "")},
	{fields: over2("{g}", "/a?x HTTP/1.0", "")},
	{fields: over2("{g}", "/a?x\r HTTP/1.1", "")},
	{fields: over2("{g}", "/a?x\tHTTP/1.1", "")},
	{fields: over2("{g}", "/a?x\x00", "")},
	{fields: over2("{g}", "/a x HTTP/1.1", ""), want: []string{`GET /a%20x%20HTTP/1.1 ""`}},
	{fields: ":method: GET /b HTTP/1.1\r\n:scheme: https\n:authority: {g}\n:path: /a"},
	{fields: ":method: GET /b\n:scheme: https\n:authority: {g}\n:path: /a"},
	{fields: ":method: GET\n:scheme: https\n:authority: {g}"},
}

// try sends every attempt while grafana, and it alone, is open to the
// device, and while the device is locked or borte-netd says nothing. An app
// reads what it should and in the one form, borte-netd was asked about each
// request an app read, and no app but grafana's is ever connected to.
func try(t *testing.T, attempts []attempt) {
	r := serveWeb(t)
	app := r.strict(t, grafanaApp, "grafana."+gate)
	for state, set := range map[string]func(*fakeNetd){
		"open":     func(f *fakeNetd) { f.status[9] = netwire.OK },
		"locked":   func(f *fakeNetd) { f.lockedAll = true },
		"unheard":  func(f *fakeNetd) { f.status[9], f.fail = netwire.OK, true },
		"not open": func(*fakeNetd) {},
	} {
		r.netd.set(set)
		for _, x := range attempts {
			what := fmt.Sprintf("%s, %s%q %q", state, x.label, x.lines+x.fields, x.body)
			want := x.want
			if state != "open" {
				want = nil
			}
			status := r.send(t, x, 10*time.Second)
			got, odd := app.read()
			if !slices.Equal(got, want) || len(odd) != 0 {
				t.Errorf("%s: the app read %q, and in another form %q", what, got, odd)
			}
			if (status == "200") != (want != nil) {
				t.Errorf("%s: answered %s", what, status)
			}
			asked := map[uint32]int{}
			for _, q := range r.netd.questions() {
				if asked[q.place]++; q.place != 9 && (q.place != 5 || !x.wiki) {
					t.Errorf("%s: borte-netd was asked about place %d", what, q.place)
				}
			}
			if asked[9] < len(want) || x.wiki && (asked[5] != 1 || asked[9] != 0) {
				t.Errorf("%s: asked about %v for %d requests", what, asked, len(want))
			}
			if d := r.dials(); len(want) == 0 && len(d) != 0 && state != "open" || slices.ContainsFunc(d, func(at string) bool { return at != grafanaApp }) {
				t.Errorf("%s: connected to %v", what, d)
			}
		}
	}
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.journal.String(), "secret") {
		t.Errorf("the journal holds what was asked for:\n%s", r.journal)
	}
}

// A device reaches a web place only with a grant for it, whatever name or
// address it puts in the TLS name, the Host, the request line or a header.
func TestADeviceReachesOnlyThePlacesItMayOpen(t *testing.T) { try(t, heads) }

// However a device frames a request, an app reads no more requests than
// borte-netd was asked about, each written in the one form.
func TestARequestsFramingNeverReachesTheApp(t *testing.T) { try(t, framings) }

// beyond is a request over HTTP/2 that says it has no body, and one after it.
var beyond = attempt{fields: over2("{g}", "/a", "\ncontent-length: 0"), body: "GET /b HTTP/1.1\r\n\r\n"}

// A body longer than its request says breaks the request off. That may come
// before the app has the request or after it, so the app reads the request
// as its headers say, or nothing; never the body.
func TestABodyPastItsLengthNeverReachesTheApp(t *testing.T) {
	r := serveWeb(t)
	app := r.strict(t, grafanaApp, "grafana."+gate)
	r.netd.set(func(f *fakeNetd) { f.status[9] = netwire.OK })
	var got, odd []string
	read := func() {
		g, o := app.read()
		got, odd = append(got, g...), append(odd, o...)
	}
	const times = 20
	held := beyond
	held.between = func() { // the body goes once the app has the request
		for until, had := time.Now().Add(5*time.Second), len(got); len(got) == had && len(odd) == 0 && time.Now().Before(until); read() {
			time.Sleep(time.Millisecond)
		}
	}
	for range times {
		r.send(t, held, 10*time.Second)
	}
	if len(got) != times {
		t.Errorf("the app read %d requests of %d before their bodies went", len(got), times)
	}
	for range times {
		r.send(t, beyond, 10*time.Second)
	}
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	read()
	if len(odd) != 0 || len(got) > 2*times || slices.ContainsFunc(got, func(g string) bool { return g != `GET /a ""` }) {
		t.Errorf("the app read %q, and in another form %q", got, odd)
	}
	if asked := len(r.netd.questions()); asked < len(got) {
		t.Errorf("%d questions for %d requests", asked, len(got))
	}
}

// Whatever a device sends, an app reads only requests borte-netd said yes
// to, each in the one form and for its own name.
func FuzzWhatAnAppReads(f *testing.F) {
	for _, x := range slices.Concat(heads, framings) {
		if x.label == "" {
			f.Add(x.fields != "", x.lines+x.fields, x.body)
		}
	}
	f.Add(true, beyond.fields, beyond.body)
	r := serveWeb(f)
	r.netd.set(func(n *fakeNetd) { n.status[9] = netwire.OK })
	app := r.strict(f, grafanaApp, "grafana."+gate)
	f.Fuzz(func(t *testing.T, h2 bool, sent, body string) {
		x := attempt{lines: sent}
		if h2 {
			x = attempt{fields: sent, body: body}
		}
		read := func() []string {
			got, odd := app.read()
			if len(odd) != 0 {
				t.Errorf("the app read %q", odd)
			}
			return got
		}
		for again := 0; ; again++ {
			r.send(t, x, 200*time.Millisecond)
			got := read()
			if d := r.dials(); slices.ContainsFunc(d, func(at string) bool { return at != grafanaApp }) {
				t.Errorf("connected to %v", d)
			}
			asked := 0
			for _, q := range r.netd.questions() {
				if q.place == 9 { // the one the app is behind
					asked++
				}
			}
			if asked >= len(got) {
				return
			}
			if again == 2 {
				t.Fatalf("%d questions, and the app read %q", asked, got)
			}
			// A request its device broke off may reach the app a moment
			// later, among the next one's. One read and never asked about
			// is read so again.
			time.Sleep(100 * time.Millisecond)
			read()
			r.netd.questions()
		}
	})
}
