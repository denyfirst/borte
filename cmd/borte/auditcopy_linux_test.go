//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/appcert"
	"github.com/denyfirst/borte/internal/install"
	"github.com/denyfirst/borte/internal/logserver"
	"github.com/denyfirst/borte/internal/rootwire"
)

var (
	copyNow  = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	logsCert = appcert.Cert{SHA256: [32]byte{0x4e, 0x1f, 31: 0xaa}, For: "logs.example.org", Until: time.Date(2034, 3, 12, 0, 0, 0, 0, time.UTC).Unix()}
	logsAt   = logserver.Server{At: netip.MustParseAddrPort("10.20.1.50:6514"), Name: "logs.example.org", Cert: logsCert}
	oldLogs  = logserver.Server{At: netip.MustParseAddrPort("10.20.1.40:6514"), Name: "old.example.org", Cert: appcert.Cert{Name: "old.example.org"}}
)

// copyStand is a gate's copy of the audit log below a temporary directory.
// systemd, borted and the log server are played: borte-log has what was in its
// file when it last started.
type copyStand struct {
	*copying
	t      *testing.T
	saw    looked
	sawErr error
	own    []netip.Addr
	ran    []string
	boot   bool   // borte-log's socket is there at every boot, and now
	runs   string // what borte-log runs with; "" when it does not
	told   []rootwire.Note
	fails  map[string]error // systemd's, by the command's start; borted's, by the note
	says   []*rootwire.Copy // how the copy stands, each time borted is asked; the last stays
	asked  func(times int)  // what happens as borted is asked
	times  int
}

func newCopy(t *testing.T) *copyStand {
	t.Helper()
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("borte-log's file is written as root writes it")
	}
	top := t.TempDir()
	if err := errors.Join(os.Chmod(top, 0o755), os.MkdirAll(filepath.Join(top, install.UnitDir), 0o755)); err != nil { // #nosec G301 G302 -- as on a gate.
		t.Fatal(err)
	}
	s := &copyStand{t: t, fails: map[string]error{}, saw: looked{At: logsAt.At, Cert: logsCert}, own: []netip.Addr{netip.MustParseAddr("203.0.113.9")}}
	s.copying = &copying{block: netip.MustParsePrefix("10.77.0.0/24"), top: top, now: func() time.Time { return copyNow }, every: time.Millisecond, stalls: time.Minute,
		look: func(host string, port int) (looked, error) { return s.saw, s.sawErr },
		here: func() ([]netip.Addr, error) { return s.own, nil }, systemctl: s.systemd, borted: s.answers}
	return s
}

func (s *copyStand) file() string {
	b, _ := os.ReadFile(filepath.Join(s.top, install.LogDropIn))
	return string(b)
}

func (s *copyStand) systemd(args ...string) error {
	command := strings.Join(args, " ")
	s.ran = append(s.ran, command)
	for start, err := range s.fails {
		if strings.HasPrefix(command, start) && err != nil {
			delete(s.fails, start) // once
			return err
		}
	}
	switch command {
	case "is-enabled --quiet borte-log.socket":
		if !s.boot {
			return errors.New("disabled")
		}
	case "enable --now borte-log.socket":
		s.boot = true
	case "restart borte-log.service":
		if s.runs = s.file(); s.runs == "" {
			return errors.New("exit status 2")
		}
	case "disable --now borte-log.socket":
		s.boot = false
	case "stop borte-log.service":
		s.runs = ""
	case "daemon-reload":
	default:
		s.t.Errorf("systemctl %s", command)
	}
	return nil
}

func (s *copyStand) answers(r rootwire.Request) (rootwire.Reply, error) {
	if _, err := rootwire.EncodeRequest(r); err != nil || r.Verb != rootwire.AuditCopy {
		s.t.Errorf("borted would refuse %+v", r)
	}
	if r.Note != "" {
		s.told = append(s.told, r.Note)
		return rootwire.Reply{OK: true}, s.fails[string(r.Note)]
	}
	s.times++
	if s.asked != nil {
		s.asked(s.times)
	}
	if len(s.says) == 0 || s.fails["borted"] != nil {
		return rootwire.Reply{OK: true}, s.fails["borted"]
	}
	c := s.says[0]
	if len(s.says) > 1 {
		s.says = s.says[1:]
	}
	if _, err := rootwire.EncodeReply(r, rootwire.Reply{OK: true, Copy: c}); err != nil {
		s.t.Errorf("no answer of borted's: %+v", c)
	}
	return rootwire.Reply{OK: true, Copy: c}, nil
}

// offByHand is a copy that went to old.example.org until root had systemd keep
// borte-log off, without borte.
func (s *copyStand) offByHand() string {
	was := s.on()
	s.boot, s.runs = false, ""
	return was
}

// on has the copy go to old.example.org, as root turned it on before.
func (s *copyStand) on() string {
	s.t.Helper()
	f := must[install.File](s.t)(install.LogTo(oldLogs))
	if err := install.Write(s.top, []install.File{f}, rootIDs()); err != nil {
		s.t.Fatal(err)
	}
	s.boot, s.runs = true, f.Content
	return f.Content
}

// turnedOn has root turn the copy on with these answers.
func (s *copyStand) turnedOn(host string, answers ...string) (string, error) {
	s.t.Helper()
	var said []func(string) string
	for _, a := range answers {
		said = append(said, types(a))
	}
	in, out := person(s.t, said...)
	out.colon = true
	err := s.turnOn(out, in, host, 6514)
	return out.String(), err
}

func trial(sent, last uint64) *rootwire.Copy {
	return &rootwire.Copy{Server: logsAt.String(), Trial: true, Since: 1, Sent: sent, Last: last}
}

func thatFails(c *rootwire.Copy, tries int) *rootwire.Copy {
	c.Tries, c.Failing, c.Wrong, c.Waiting = tries, copyNow.Add(-3*time.Hour).Unix(), "logs.example.org does not answer.", "Nothing is lost: 12 records wait here, and go once it does. Borte tries again every 15 minutes."
	return c
}

func arrived(sent uint64) *rootwire.Copy {
	return &rootwire.Copy{Server: logsAt.String(), Since: copyNow.Unix(), Sent: sent, Last: sent, Arrived: copyNow.Add(-2 * time.Minute).Unix()}
}

func TestKernelRootTurnsTheAuditLogsCopyOn(t *testing.T) {
	for _, before := range []bool{false, true} {
		s := newCopy(t)
		if before {
			s.on()
		}
		s.says = []*rootwire.Copy{nil, trial(0, 1283), trial(1200, 1283), arrived(1284)}
		shown, err := s.turnedOn("logs.example.org", "yes")
		if err != nil {
			t.Fatalf("%v\n%s", err, shown)
		}
		want := `Your log server gets every record of the audit log, from the first one on, and each new one within
seconds. They hold people's names, and when they signed in and unlocked.

logs.example.org is 10.20.1.50. On port 6514 it shows this certificate:

    For       logs.example.org
    Made by   itself
    Until     12 March 2034
    SHA-256   4E:1F:00:00:00:00:00:00:00:00:00:00:00:00:00:00:
              00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:AA

See the same on the log server, with its own certificate's file:
    openssl x509 -in FILE -noout -fingerprint -sha256

Type yes if they are the same: ` + "\n\r   0 of 1,283 records arrived\r   1,200 of 1,283 records arrived\r   1,284 records arrived         \n" +
			"The copy is on. The audit log's page says when the last record arrived.\n"
		if shown != want {
			t.Errorf("the terminal says:\n%q\nnot:\n%q", shown, want)
		}
		if !slices.Equal(s.told, []rootwire.Note{rootwire.NoteCopyTo}) || !s.boot || s.runs != must[install.File](t)(install.LogTo(logsAt)).Content || s.runs != s.file() {
			t.Errorf("borted heard %q; borte-log is there: %t, and runs with:\n%s", s.told, s.boot, s.runs)
		}
	}
}

// One try that fails on the way, after some of the log arrived, does not end
// it. Nor does the time all of it takes, as long as records go on arriving.
func TestKernelALongLogArrivesAllTheSame(t *testing.T) {
	s := newCopy(t)
	s.says = []*rootwire.Copy{nil, trial(0, 500), trial(100, 500), thatFails(trial(100, 500), 1), trial(500, 500), arrived(501)}
	if shown, err := s.turnedOn("logs.example.org", "yes"); err != nil {
		t.Errorf("%v\n%s", err, shown)
	}
	// rsyslog closes without a word, and root hears what that means.
	s = newCopy(t)
	closes := arrived(501)
	closes.Unsure = true
	s.says = []*rootwire.Copy{nil, trial(0, 500), closes}
	if shown, err := s.turnedOn("logs.example.org", "yes"); err != nil || !strings.HasSuffix(shown, "arrived.\n\n"+paragraph(unsure(logsAt))) {
		t.Errorf("%v\n%s", err, shown)
	}
	s = newCopy(t)
	s.every, s.stalls, s.says = 10*time.Millisecond, 400*time.Millisecond, []*rootwire.Copy{nil}
	for i := range uint64(30) {
		s.says = append(s.says, trial(100*i, 3000), trial(100*i, 3000)) // borted is asked more often than records go
	}
	s.says = append(s.says, arrived(3001))
	if shown, err := s.turnedOn("logs.example.org", "yes"); err != nil {
		t.Errorf("%v\n%s", err, shown)
	}
}

// A yes that root typed before the certificate was on the screen is not one to
// it.
func TestKernelAYesBeforeTheCertificateCountsForNothing(t *testing.T) {
	s := newCopy(t)
	typed := make(chan string, 1)
	typed <- "yes"
	in, out := &console{lines: typed, stop: make(chan os.Signal, 1)}, &screen{shown: make(chan string), colon: true}
	go func() { <-out.shown; in.stop <- os.Interrupt }()
	if err := s.turnOn(out, in, "logs.example.org", 6514); err == nil || err.Error() != "cancelled: nothing changed" || s.file() != "" {
		t.Errorf("%v\n%s", err, out.String())
	}
}

// Whatever stops root on the way, all is as it was, also a copy that goes
// somewhere else already.
func TestKernelACopyThatWasNotTurnedOnChangesNothing(t *testing.T) {
	broken := errors.New("broken")
	yes := []string{"yes"}
	for name, tt := range map[string]struct {
		answers []string
		change  func(s *copyStand)
		say     string
	}{
		"borted does not answer": {nil, func(s *copyStand) { s.fails["borted"] = broken }, "broken"},
		"nothing answers":        {nil, func(s *copyStand) { s.sawErr = errors.New("nothing answers there") }, "nothing answers there. Nothing changed"},
		"this server":            {nil, func(s *copyStand) { s.own = append(s.own, logsAt.At.Addr()) }, "10.20.1.50 is this server"},
		"this server's loopback": {nil, func(s *copyStand) { s.saw.At = netip.MustParseAddrPort("127.0.0.2:6514") }, "127.0.0.2 is this server"},
		"a device":               {nil, func(s *copyStand) { s.saw.At = netip.MustParseAddrPort("10.77.0.10:6514") }, "Borte sends the log to no device"},
		"another port":           {nil, func(s *copyStand) { s.saw.At = netip.MustParseAddrPort("10.20.1.50:514") }, "cannot be read"},
		"no certificate":         {nil, func(s *copyStand) { s.saw.Cert = appcert.Cert{} }, "cannot be read"},
		"root leaves":            {nil, nil, "cancelled: nothing changed"},
		"root says no":           {[]string{"no"}, nil, "you did not type yes: nothing changed"},
		"a yes that is not one":  {[]string{"y"}, nil, "you did not type yes: nothing changed"},
		"systemd does not read":  {yes, func(s *copyStand) { s.fails["daemon-reload"] = broken }, "broken"},
		"no socket":              {yes, func(s *copyStand) { s.fails["enable"] = broken }, "broken"},
		"borte-log ends":         {yes, func(s *copyStand) { s.fails["restart"] = broken }, "broken"},
		"borted does not begin":  {yes, func(s *copyStand) { s.fails["copy-to"] = broken }, "broken\nThe copy was not turned on: all is as it was before"},
		"nothing arrives": {yes, func(s *copyStand) { s.says = []*rootwire.Copy{nil, trial(0, 5), thatFails(trial(0, 5), 1)} },
			"logs.example.org does not answer\nThe copy was not turned on: all is as it was before"},
		"it stops half way": {yes, func(s *copyStand) {
			s.says = []*rootwire.Copy{nil, trial(100, 500), thatFails(trial(100, 500), 1), thatFails(trial(100, 500), 2)}
		}, "logs.example.org does not answer\nThe copy was not turned on"},
		"it stands still": {yes, func(s *copyStand) { s.stalls, s.says = time.Millisecond, []*rootwire.Copy{nil, trial(0, 5)} }, "no record went out"},
		"borted forgot":   {yes, nil, "borted does not send the log there any more"},
		"borted sends it elsewhere": {yes, func(s *copyStand) {
			s.says = []*rootwire.Copy{nil, {Server: oldLogs.String(), Since: 1, Sent: 5, Last: 5, Arrived: 1}}
		}, "borted does not send the log there any more"},
		"root leaves meanwhile": {yes, func(s *copyStand) {
			s.says = []*rootwire.Copy{nil, trial(0, 5)}
		}, "cancelled\nThe copy was not turned on"},
	} {
		for before, set := range map[string]func(*copyStand) string{"none": func(*copyStand) string { return "" }, "on": (*copyStand).on, "off by hand": (*copyStand).offByHand} {
			s := newCopy(t)
			was := set(s)
			boot, runs := s.boot, s.runs
			if tt.change != nil {
				tt.change(s)
			}
			var said []func(string) string
			for _, a := range tt.answers {
				said = append(said, types(a))
			}
			in, out := person(t, said...)
			out.colon = true
			if name == "root leaves meanwhile" {
				s.asked = func(times int) {
					if times == 4 {
						in.stop <- os.Interrupt
					}
				}
			}
			err := s.turnOn(out, in, "logs.example.org", 6514)
			if err == nil || !strings.Contains(err.Error(), tt.say) {
				t.Errorf("%s: %v\n%s", name, err, out.String())
			}
			if s.file() != was || s.boot != boot || s.runs != runs {
				t.Errorf("%s, and the copy before was %s: borte-log is there: %t, runs with:\n%s\nand its file holds:\n%s", name, before, s.boot, s.runs, s.file())
			}
			_, gone := os.Stat(filepath.Dir(filepath.Join(s.top, install.LogDropIn)))
			if was == "" && !errors.Is(gone, os.ErrNotExist) {
				t.Errorf("%s: the folder of borte-log's file stays", name)
			}
			if n := len(s.told); n != 0 && s.told[n-1] != rootwire.NoteCopyBack {
				t.Errorf("%s: borted heard %q", name, s.told)
			}
		}
	}
}

// What cannot be put back is said.
func TestKernelACopyThatStaysHalfOnIsSaid(t *testing.T) {
	s := newCopy(t)
	s.says = []*rootwire.Copy{nil, thatFails(trial(0, 5), 1)}
	s.fails["copy-back"], s.fails["disable"] = errors.New("borted is gone"), errors.New("systemd is gone")
	_, err := s.turnedOn("logs.example.org", "yes")
	for _, want := range []string{"does not answer\nNot all is as it was before: ", "borted is gone", "systemd is gone"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q is not in: %v", want, err)
		}
	}
	if s.file() != "" || s.runs != "" {
		t.Errorf("borte-log runs with:\n%s", s.runs)
	}
}

func TestKernelTheTerminalSaysWhoseCertificateItIs(t *testing.T) {
	for name, tt := range map[string]struct {
		host string
		cert appcert.Cert
		say  string
	}{
		"a public one": {"logs.example.org", appcert.Cert{Name: "logs.example.org"}, "logs.example.org is 10.20.1.50. On port 6514 it shows a certificate that a public authority made for\n" +
			"logs.example.org.\nBorte sends the log there only while it shows a certificate for that name.\n\nType yes if that is your log server: "},
		"another name's": {"logs.example.org", appcert.Cert{Name: "*.example.net"}, "made for\n*.example.net. That is another name than the one you gave.\n"},
		"an address":     {"10.20.1.50", logsCert, "\n\nOn port 6514 10.20.1.50 shows this certificate:\n\n    For       logs.example.org\n    Made by   itself\n"},
		"no name's": {"logs.example.org", appcert.Cert{SHA256: [32]byte{1}, By: "Example Internal CA", Until: 1},
			"    For       nobody: it names none\n    Made by   Example Internal CA\n    Until     1 January 1970\n"},
	} {
		s := newCopy(t)
		s.saw.Cert = tt.cert
		if shown, _ := s.turnedOn(tt.host, "no"); !strings.Contains(shown, tt.say) {
			t.Errorf("%s: the terminal says:\n%s", name, shown)
		}
	}
}

func TestKernelRootTurnsTheAuditLogsCopyOff(t *testing.T) {
	off := func(s *copyStand) string {
		t.Helper()
		var out bytes.Buffer
		if err := s.turnOff(&out); err != nil {
			t.Error(err)
		}
		if s.boot || s.runs != "" || s.file() != "" || !slices.Equal(s.told, []rootwire.Note{rootwire.NoteCopyOff}) {
			t.Errorf("it is there: %t, runs with %q and borted heard %q", s.boot, s.runs, s.told)
		}
		return out.String()
	}
	s := newCopy(t)
	s.on()
	s.says = []*rootwire.Copy{arrived(5)}
	if say := off(s); !strings.HasPrefix(say, "The copy is off.") {
		t.Error(say)
	}
	if say := off(newCopy(t)); say != "There is no copy of the audit log: nothing changed.\n" {
		t.Error(say)
	}
	// borted cannot say whether there was one.
	s = newCopy(t)
	s.on()
	s.fails["borted"] = errors.New("broken")
	if say := off(s); !strings.HasPrefix(say, "The copy is off.") {
		t.Error(say)
	}
	// A step that fails keeps none of the others from being taken.
	for _, step := range []string{"disable", "stop", "daemon-reload", "copy-off"} {
		s := newCopy(t)
		s.on()
		s.fails[step] = errors.New("broken")
		if err := s.turnOff(&bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "broken") || s.file() != "" || len(s.told) != 1 || len(s.ran) != 3 {
			t.Errorf("%s: %v, after %q", step, err, s.ran)
		}
	}
	// What root wrote beside it stays.
	s = newCopy(t)
	s.on()
	own := filepath.Join(filepath.Dir(filepath.Join(s.top, install.LogDropIn)), "own.conf")
	put(t, own, []byte("[Service]\n"), 0o644)
	off(s)
	if _, err := os.Stat(own); err != nil {
		t.Error(err)
	}
}

func TestTheTerminalSaysHowTheCopyStands(t *testing.T) {
	ends := "\n" + copyEnds
	unsure := arrived(1284)
	unsure.Unsure = true
	for name, tt := range map[string]struct {
		c    *rootwire.Copy
		want string
	}{
		"none": {nil, "There is no copy of the audit log on another machine. Whoever takes this server\nover could write the log anew, and nobody could tell.\n\n" +
			"Send one to your log server   sudo borte audit --to HOST\n"},
		"whole": {arrived(1284), "The copy goes to logs.example.org, 10.20.1.50 port 6514, since 29 December 2026.\nIt has every record, up to 1,284. The last one arrived 2 minutes ago.\n" + ends},
		"on its way": {thatFails(trial(100, 1284), 1), "The whole log is on its way to logs.example.org, 10.20.1.50 port 6514. The copy is on once it is there.\n100 of 1,284 records arrived.\n\n" +
			"It fails since 29 December 2026, 09:00 UTC. logs.example.org does not answer.\n" +
			"Nothing is lost: 12 records wait here, and go once it does. Borte tries again\nevery 15 minutes.\n" + ends},
		"unsure": {unsure, "The copy goes to logs.example.org, 10.20.1.50 port 6514, since 29 December 2026.\nIt has every record, up to 1,284. The last one arrived 2 minutes ago.\n\n" +
			"logs.example.org closes each connection without saying that it read everything,\nas rsyslog does. So somebody who holds the network in between could keep records\n" +
			"from it. On the log server, borte audit --check FILE shows whether one is\nmissing.\n" + ends},
	} {
		g := &copying{now: func() time.Time { return copyNow }, borted: func(r rootwire.Request) (rootwire.Reply, error) {
			_, err := rootwire.EncodeReply(r, rootwire.Reply{OK: true, Copy: tt.c})
			return rootwire.Reply{OK: true, Copy: tt.c}, err
		}}
		var out bytes.Buffer
		if err := g.show(&out); err != nil || out.String() != tt.want {
			t.Errorf("%s: %v:\n%s", name, err, out.String())
		}
	}
	behind := arrived(1272)
	behind.Last = 1284
	g := &copying{now: func() time.Time { return copyNow }, borted: func(rootwire.Request) (rootwire.Reply, error) {
		return rootwire.Reply{OK: true, Copy: thatFails(behind, 4)}, nil
	}}
	var out bytes.Buffer
	if err := g.show(&out); err != nil || !strings.Contains(out.String(), "\nIt has the records up to 1,272. The last one arrived 2 minutes ago.\n\nIt fails since ") {
		t.Errorf("%v:\n%s", err, out.String())
	}
}

// What the child saw is read strictly, and nothing else it says is shown.
func TestWhatTheChildSaysIsReadStrictly(t *testing.T) {
	good := string(must[[]byte](t)(json.Marshal(looked{At: logsAt.At, Cert: logsCert})))
	if l, err := readLooked([]byte(good+"\n"), "logs.example.org", 6514); err != nil || l.At != logsAt.At || l.Cert != logsCert {
		t.Errorf("%+v, %v", l, err)
	}
	const unread = "what the log server showed cannot be read"
	for text, want := range map[string]string{
		`{"cert":{},"why":"no-name"}`: "logs.example.org has no address that this server can find",
		string(must[[]byte](t)(json.Marshal(looked{At: logsAt.At, Why: noAnswer}))):  "nothing answers at logs.example.org, which is 10.20.1.50, port 6514",
		string(must[[]byte](t)(json.Marshal(looked{At: logsAt.At, Why: noTLS}))):     "what answers at logs.example.org, which is 10.20.1.50, port 6514 does not speak TLS 1.2 or newer",
		string(must[[]byte](t)(json.Marshal(looked{At: logsAt.At, Why: "\x1b[2J"}))): unread,
		string(must[[]byte](t)(json.Marshal(looked{Cert: logsCert}))):                unread,
		string(must[[]byte](t)(json.Marshal(looked{At: logsAt.At}))):                 unread,
		strings.Replace(good, `"For":"logs`, `"For":"\u001b[2Jlogs`, 1):              unread,
		strings.Replace(good, `{`, `{"more":1,`, 1):                                  unread,
		good + good: unread,
		"":          unread,
		"no":        unread,
	} {
		if _, err := readLooked([]byte(text), "logs.example.org", 6514); err == nil || err.Error() != want {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// The child sees a log server's certificate, and says why it sees none.
func TestTheChildSeesACertificate(t *testing.T) {
	key := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	of := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "logs.example.org"}, DNSNames: []string{"logs.example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der := must[[]byte](t)(x509.CreateCertificate(rand.Reader, of, of, &key.PublicKey, key))
	l := must[net.Listener](t)(tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}))
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = c.Read(make([]byte, 1)); _ = c.Close() }()
		}
	}()
	at := netip.MustParseAddrPort(l.Addr().String())
	if got := see(t.Context(), "127.0.0.1", at.Port()); got.Why != "" || got.At != at || got.Cert.SHA256 != sha256.Sum256(der) || got.Cert.For != "logs.example.org" {
		t.Errorf("%+v", got)
	}

	plain := must[net.Listener](t)(net.Listen("tcp", "127.0.0.1:0"))
	defer plain.Close()
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("220 not a log server\r\n"))
			_ = c.Close()
		}
	}()
	if got := see(t.Context(), "127.0.0.1", netip.MustParseAddrPort(plain.Addr().String()).Port()); got.Why != noTLS {
		t.Errorf("%+v", got)
	}
	_ = l.Close()
	if got := see(t.Context(), "127.0.0.1", at.Port()); got.Why != noAnswer || got.At != at {
		t.Errorf("%+v", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := see(ctx, "logs.example.invalid", 6514); got.Why != noName {
		t.Errorf("%+v", got)
	}
}

// A name may lead to several addresses, and one that shows a certificate is
// enough. Four are tried.
func TestTheChildTriesALogServersAddresses(t *testing.T) {
	key := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	of := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"logs.example.org"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der := must[[]byte](t)(x509.CreateCertificate(rand.Reader, of, of, &key.PublicKey, key))
	plain := must[net.Listener](t)(net.Listen("tcp", "127.0.0.2:0"))
	defer plain.Close()
	port := netip.MustParseAddrPort(plain.Addr().String()).Port()
	logs := must[net.Listener](t)(tls.Listen("tcp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.5"), port).String(),
		&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}))
	defer logs.Close()
	for _, l := range []net.Listener{plain, logs} {
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { _, _ = c.Write([]byte("220 hello\r\n")); _ = c.Close() }() // which is TLS on logs
			}
		}()
	}
	for _, tt := range []struct {
		at   []int // 1 and 3 do not answer, 2 speaks no TLS, 5 is the log server
		want int
		why  unseen
	}{
		{[]int{1, 2, 5}, 5, ""}, {[]int{1, 3}, 1, noAnswer}, {[]int{1, 2}, 2, noTLS}, {[]int{2, 1}, 2, noTLS}, {[]int{1, 3, 1, 5}, 5, ""}, {[]int{1, 3, 1, 3, 5}, 1, noAnswer},
	} {
		var addrs []netip.Addr
		for _, n := range tt.at {
			addrs = append(addrs, netip.AddrFrom4([4]byte{127, 0, 0, byte(n)})) // #nosec G115 -- one of the above.
		}
		if got := seeAt(t.Context(), "logs.example.org", addrs, port); got.Why != tt.why || got.At.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, byte(tt.want)}) { // #nosec G115 -- as above.
			t.Errorf("%v: %+v, not %d, %q", tt.at, got, tt.want, tt.why)
		}
	}
}

// Root's process starts the child as nobody, with nothing of root's own, and
// takes no more from it than a certificate needs.
func TestKernelTheChildLooksWithNothingOfRoots(t *testing.T) {
	if os.Getenv("BORTE_KERNEL_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("only root starts another user's process")
	}
	t.Setenv("BORTE_TEST_SECRET", "root's own")
	dir := must[string](t)(os.MkdirTemp("/usr", "borte-look-")) // below folders where only root writes, also on CI
	defer os.RemoveAll(dir)
	saw := looked{At: logsAt.At, Cert: logsCert}
	saw.Cert.By = "WHO"
	says := strings.Replace(string(must[[]byte](t)(json.Marshal(saw))), "WHO", "$who", 1)
	child := func(name, more string, mode os.FileMode) string {
		t.Helper()
		exe := filepath.Join(dir, name)
		put(t, exe, []byte("#!/bin/sh\nwho=\"user $(id -u), group $(id -G), ${BORTE_TEST_SECRET:-none} $(pwd) $* $(cat)\"\ncat <<END\n"+says+"\nEND\n"+more), mode)
		if err := errors.Join(os.Chmod(dir, 0o755), os.Chmod(exe, mode)); err != nil { // #nosec G302 -- programs, but for umask.
			t.Fatal(err)
		}
		return exe
	}
	uid, gid, err := lookupUser("nobody")
	if err != nil {
		t.Fatal(err)
	}
	l, err := lookWith(child("good", "", 0o755), "10.20.1.50", 6514)
	if want := fmt.Sprintf("user %d, group %d, none / look-as-nobody 10.20.1.50:6514", uid, gid); err != nil || l.At != saw.At || l.Cert.By != want {
		t.Errorf("the child is %q, not %q (%v)", l.Cert.By, want, err)
	}
	for name, exe := range map[string]string{"says too much": child("much", "printf '%5000s' ''\n", 0o755), "is anybody's to write": child("open", "", 0o777),
		"ends badly": child("ends", "exit 3\n", 0o755)} {
		if l, err := lookWith(exe, "10.20.1.50", 6514); err == nil {
			t.Errorf("a child that %s is believed: %+v", name, l)
		}
	}
}

// Root's own process never reads what a log server sends: the child does, and
// refuses to run as root.
func TestTheChildDoesNotLookAsRoot(t *testing.T) {
	var out, why bytes.Buffer
	code := lookAsNobody(strings.NewReader("127.0.0.1:1"), &out, &why)
	if os.Geteuid() == 0 {
		if code != 1 || out.Len() != 0 || why.Len() == 0 {
			t.Errorf("it looked as root: %d, %s", code, out.String())
		}
		return
	}
	if l, err := readLooked(out.Bytes(), "127.0.0.1", 1); code != 0 || err == nil || err.Error() != "nothing answers at 127.0.0.1 port 1" {
		t.Errorf("%d, %+v, %v", code, l, err)
	}
	for _, bad := range []string{"", "no name:1", "logs.example.org:0", strings.Repeat("a", 600)} {
		if out.Reset(); lookAsNobody(strings.NewReader(bad), &out, &why) != 1 || out.Len() != 0 {
			t.Errorf("%q was looked up: %s", bad, out.String())
		}
	}
}
