package certd

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/certwire"
	"github.com/denyfirst/borte/internal/issuer"
)

var rec = issuer.Record{Zone: "borte.test", Name: "_acme-challenge.gate.borte.test", Value: strings.Repeat("a", 43)}

func TestTheJournalKeepsItsRecordsAndRefusesAnythingElse(t *testing.T) {
	f := newFiles()
	j := Journal{Files: f}
	if recs, err := j.Load(); err != nil || recs != nil {
		t.Fatalf("no file: %v, %v", recs, err)
	}
	if err := j.Save([]issuer.Record{rec}); err != nil {
		t.Fatal(err)
	}
	if recs, err := j.Load(); err != nil || !slices.Equal(recs, []issuer.Record{rec}) {
		t.Fatalf("read back %v, %v", recs, err)
	}
	if err := j.Save(nil); err != nil || string(f.files[JournalFile]) != "[]" {
		t.Fatalf("emptied to %q, %v", f.files[JournalFile], err)
	}
	if err := j.Save(slices.Repeat([]issuer.Record{rec}, maxRecords+1)); !errors.Is(err, ErrDamaged) {
		t.Errorf("%d records kept: %v", maxRecords+1, err)
	}
	if err := j.Save(slices.Repeat([]issuer.Record{rec}, maxRecords)); err != nil {
		t.Errorf("%d records: %v", maxRecords, err)
	}
	for what, content := range map[string]string{
		"not JSON":          "[",
		"an object":         `{"zone":"borte.test"}`,
		"an unknown field":  `[{"zone":"borte.test","name":"x.borte.test","value":"v","token":"t"}]`,
		"a second value":    `[] []`,
		"too many records":  "[" + strings.Repeat(`{},`, maxRecords) + `{}]`,
		"trailing garbage":  `[]x`,
		"a closing bracket": `[]]`,
		"space, then x":     "[] \n x",
		"white space only":  " \t\n",
	} {
		f.files[JournalFile] = []byte(content)
		if _, err := j.Load(); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: read", what)
		}
	}
	f.files[JournalFile] = []byte("[]\n")
	if recs, err := j.Load(); err != nil || len(recs) != 0 {
		t.Errorf("a journal that ends in a line end: %v, %v", recs, err)
	}
	f.readErr = errors.New("permission denied")
	if _, err := j.Load(); err == nil {
		t.Error("a file that cannot be read was taken as empty")
	}
}

// TestTheOrdersThatWaitAreKeptAndNothingElse: a restart loses no order whose
// record a person is writing, and a file that says anything else is refused.
func TestTheOrdersThatWaitAreKeptAndNothingElse(t *testing.T) {
	f := newFiles()
	w := Waiting{Files: f}
	if all, err := w.Load(); err != nil || all != nil {
		t.Fatalf("no file: %v, %v", all, err)
	}
	pages := issuer.Asked{Which: issuer.Pages, Name: gate, Directory: dir, Order: "https://acme.test/order/1", Authz: "https://acme.test/authz/1",
		Value: strings.Repeat("a", 43), Until: t0.Add(time.Hour)}
	places := pages
	places.Which, places.Value = issuer.Places, ""
	both := []issuer.Asked{pages, places}
	if err := w.Save(both); err != nil {
		t.Fatal(err)
	}
	if all, err := w.Load(); err != nil || !slices.Equal(all, both) {
		t.Fatalf("read back %+v, %v", all, err)
	}
	good := string(f.files[WaitingFile])
	if err := w.Save(append(both, pages)); !errors.Is(err, ErrDamaged) {
		t.Errorf("three orders kept: %v", err)
	}
	for what, edit := range map[string]func(string) string{
		"not JSON":          func(string) string { return "[" },
		"an unknown field":  func(s string) string { return strings.Replace(s, `"which"`, `"token":"t","which"`, 1) },
		"a second value":    func(s string) string { return s + "[]" },
		"three orders":      func(s string) string { return "[" + strings.Trim(s, "[]") + "," + strings.Trim(s, "[]") + "]" },
		"no certificate":    func(s string) string { return strings.Replace(s, `"which":1`, `"which":0`, 1) },
		"a value that ends": func(s string) string { return strings.Replace(s, strings.Repeat("a", 43), "a\\u001b[2J", 1) },
		"plain HTTP": func(s string) string {
			return strings.Replace(s, "https://acme.test/order/1", "http://acme.test/order/1", 1)
		},
		"no end": func(s string) string { return strings.Replace(s, `,"until":"2026-12-07T10:00:00Z"`, "", 1) },
	} {
		bad := edit(good)
		if bad == good {
			t.Fatalf("%s: nothing was changed in %s", what, good)
		}
		f.files[WaitingFile] = []byte(bad)
		if _, err := w.Load(); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: read, %v", what, err)
		}
	}
	if err := w.Save(nil); err != nil || string(f.files[WaitingFile]) != "[]" {
		t.Fatalf("emptied to %q, %v", f.files[WaitingFile], err)
	}
	f.readErr = errors.New("permission denied")
	if _, err := w.Load(); err == nil {
		t.Error("a file that cannot be read was taken as empty")
	}
}

func TestTheBookKeepsTheAccountAndTheLastOutcome(t *testing.T) {
	f := newFiles()
	b, err := OpenBook(f)
	if err != nil || b.status(dir, issuer.Pages) != (certwire.Status{Directory: dir}) {
		t.Fatalf("a new book: %+v, %v", b.status(dir, issuer.Pages), err)
	}
	failed := certwire.Outcome{At: t0, Stage: issuer.StageToken, Reason: issuer.ReasonToken}
	if err := b.ended(issuer.Pages, failed, ""); err != nil {
		t.Fatal(err)
	}
	if err := b.ended(issuer.Pages, certwire.Outcome{At: t0.Add(time.Hour)}, account); err != nil {
		t.Fatal(err)
	}
	// An order that found no account keeps the one known.
	if err := b.ended(issuer.Pages, failed, ""); err != nil {
		t.Fatal(err)
	}
	again, err := OpenBook(f)
	if err != nil || again.status(dir, issuer.Pages) != (certwire.Status{Directory: dir, Account: account, Last: failed}) {
		t.Fatalf("read back %+v, %v", again.status(dir, issuer.Pages), err)
	}
	// What the protocol could not carry is not kept.
	for what, o := range map[string]certwire.Outcome{
		"a part of a second": {At: t0.Add(time.Millisecond)},
		"a stage alone":      {At: t0, Stage: issuer.StageToken},
		"a reason alone":     {At: t0, Reason: issuer.ReasonToken},
		"after 2100":         {At: time.Unix(certwire.MaxTime+1, 0)},
	} {
		if err := b.ended(issuer.Pages, o, ""); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: kept", what)
		}
	}
	if err := b.ended(issuer.Pages, failed, "http://acme.test/acct/7"); !errors.Is(err, ErrDamaged) {
		t.Error("an account that is not HTTPS was kept")
	}
	f.writeErr = errors.New("disk full")
	if err := b.ended(issuer.Pages, failed, ""); err == nil {
		t.Error("a book that could not be written said it was kept")
	}
}

func TestADamagedBookStartsEmptyAndSaysSo(t *testing.T) {
	for what, content := range map[string]string{
		"not JSON":           "{",
		"an unknown field":   `{"account":"https://acme.test/acct/7","token":"x"}`,
		"plain HTTP":         `{"account":"http://acme.test/acct/7"}`,
		"a reason alone":     `{"at":"2026-12-07T09:00:00Z","reason":5}`,
		"an unknown reason":  `{"at":"2026-12-07T09:00:00Z","stage":2,"reason":200}`,
		"another zone":       `{"at":"2026-12-07T13:00:00+04:00"}`,
		"a part of a second": `{"at":"2026-12-07T09:00:00.5Z"}`,
		"a second value":     `{} {}`,
		"a closing brace":    `{}}`,
	} {
		f := newFiles()
		f.files[BookFile] = []byte(content)
		b, err := OpenBook(f)
		if !errors.Is(err, ErrDamaged) || b == nil || b.status(dir, issuer.Pages) != (certwire.Status{Directory: dir}) {
			t.Errorf("%s: %v, %+v", what, err, b)
		}
	}
	f := newFiles()
	f.files[BookFile] = []byte(`{"account":"https://acme.test/acct/7","at":"2026-12-07T09:00:00Z","stage":2,"reason":3}`)
	b, err := OpenBook(f)
	if err != nil || b.status(dir, issuer.Pages).Account != account || b.status(dir, issuer.Pages).Last.Reason != issuer.ReasonToken {
		t.Errorf("a whole book: %+v, %v", b.status(dir, issuer.Pages), err)
	}
}

func TestTheAccountKeyIsMadeOnceAndNeverReplaced(t *testing.T) {
	f := newFiles()
	key, err := AccountKey(f)
	if err != nil || key.Curve != elliptic.P256() {
		t.Fatalf("made %v, %v", key, err)
	}
	again, err := AccountKey(f)
	if err != nil || !again.Equal(key) {
		t.Fatalf("read back another key: %v", err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for what, k := range map[string]any{"a P-384 key": p384, "an Ed25519 key": ed} {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		f.files[KeyFile] = der
		if _, err := AccountKey(f); !errors.Is(err, ErrKey) {
			t.Errorf("%s: taken", what)
		}
		if string(f.files[KeyFile]) != string(der) {
			t.Errorf("%s: replaced", what)
		}
	}
	f.files[KeyFile] = []byte("not a key")
	if _, err := AccountKey(f); !errors.Is(err, ErrKey) {
		t.Error("garbage was taken")
	}
	f = newFiles()
	f.writeErr = errors.New("disk full")
	if _, err := AccountKey(f); err == nil {
		t.Error("a key that could not be kept was used")
	}
	f = newFiles()
	f.readErr = errors.New("permission denied")
	if _, err := AccountKey(f); err == nil || len(f.files) != 0 {
		t.Error("a key that could not be read was replaced")
	}
}
