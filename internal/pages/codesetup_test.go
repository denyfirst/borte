package pages

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/cryptotest"

	bolt "go.etcd.io/bbolt"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/denyfirst/borte/internal/audit"
	"github.com/denyfirst/borte/internal/factor"
	"github.com/denyfirst/borte/internal/unlock"
)

// decoded reads an answer as exactly one value of v's shape.
func decoded[T any](t *testing.T, w interface{ Bytes() []byte }) T {
	t.Helper()
	var v T
	d := json.NewDecoder(bytes.NewReader(w.Bytes()))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil || d.More() {
		t.Fatalf("an answer of another shape: %v\n%s", err, w.Bytes())
	}
	return v
}

// freshAgain gives Leyla's session a fresh code.
func (l *lab) freshAgain(w world) {
	l.t.Helper()
	if res := l.change(w.token, w.csrf, "/api/fresh", `{"code":"`+l.code("Leyla Aliyeva")+`"}`); res.Code != http.StatusOK {
		l.t.Fatal(res.Code, res.Body)
	}
}

// showFor asks for a key for a person's code in Leyla's dialog, and gives
// the key Borte drew for it: the lab's randomness starts again from the
// same seed for the answer and for the key drawn here.
func (l *lab) showFor(w world, person string, from uint64) (keyShown, factor.Seed) {
	l.t.Helper()
	cryptotest.SetGlobalRandom(l.t, from)
	res := l.change(w.token, w.csrf, "/api/people/code/show", `{"id":"`+person+`"}`)
	if res.Code != http.StatusOK {
		l.t.Fatalf("showing a key: %d %s", res.Code, res.Body)
	}
	cryptotest.SetGlobalRandom(l.t, from)
	seed, err := factor.NewSeed()
	if err != nil {
		l.t.Fatal(err)
	}
	if strings.Contains(res.Body.String(), seed.Text()) || strings.Contains(res.Body.String(), strings.ToLower(seed.Text())) {
		l.t.Fatal("the answer carries the key as text")
	}
	for _, f := range append(forms(seed[:]), seed.Text(), strings.ToLower(seed.Text())) {
		if strings.Contains(l.logs.String(), f) || strings.Contains(fmt.Sprint(l.all()), f) {
			l.t.Fatal("the key reached the log or the audit log")
		}
	}
	return decoded[keyShown](l.t, res.Body), seed
}

// TestAnAdminSetsUpACodeInPerson: showing a key for someone's code hands
// out what sets it up, so it needs a fresh code. The key goes out once, as
// a QR code alone, for two minutes, and waits for its first code from the
// same admin's dialog: a wrong or malformed one changes nothing, another
// admin's is not taken, and the right one makes the key the person's code.
// Each step that changes something is in the audit log; the key is not.
func TestAnAdminSetsUpACodeInPerson(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	body := `{"id":"` + w.rauf.ID + `"}`
	l.netd.took()
	l.stale(w)
	before, records := l.objects(), len(l.all())
	l.refusedFresh(w, "/api/people/code/show", body, "Showing a key for someone's code needs a code from your authenticator app. Your last one was 11 minutes ago, and Borte asks again after ten.")
	l.untouched("a stale session", before, records)
	l.freshAgain(w)

	k, seed := l.showFor(w, w.rauf.ID, 6)
	rows, err := draw(factor.URI(seed, "Rauf@"+name))
	if err != nil {
		t.Fatal(err)
	}
	if k.Left != 120 || strings.Join(k.QR, "\n") != strings.Join(rowsText(rows), "\n") {
		t.Fatalf("the key shown is not Rauf's key for this gate: %+v", k)
	}
	r := l.audit()
	if r[0].Action != "code-setup" || r[0].Outcome != audit.Done || r[0].Actor != "Leyla Aliyeva" || r[0].Device != leylaAt ||
		r[0].Say != "Leyla Aliyeva showed a key for Rauf's code on the admin pages, for two minutes." {
		t.Fatalf("audit: %+v", r[0])
	}
	// A key shown in an admin's dialog is no state of the person's code.
	if c := l.codeOfPerson(w.rauf.ID); c != (unlock.Code{}) {
		t.Fatalf("Rauf's code: %+v", c)
	}

	kamal, kamalCSRF := l.signIn("Kamal", kamalAt)
	// A wrong, a malformed and another admin's first code change nothing.
	finish := func(token, csrf, code string) *httptest.ResponseRecorder {
		from := leylaAt
		if token != w.token {
			from = kamalAt
		}
		return l.do(call{method: "POST", path: "/api/people/code/finish", from: from, cookie: token, header: map[string]string{CSRFHeader: csrf},
			body: `{"id":"` + w.rauf.ID + `","code":"` + code + `"}`})
	}
	before, records = l.objects(), len(l.all())
	if res := finish(w.token, w.csrf, badCode(seed, l)); res.Code != http.StatusUnprocessableEntity || said(t, res).Say != sayFirstCode {
		t.Fatalf("a wrong first code: %d %s", res.Code, res.Body)
	}
	l.untouched("a wrong first code", before, records)
	for _, bad := range []string{"12345", "1234567", "12345a", " 123456"} {
		if res := finish(w.token, w.csrf, bad); res.Code != http.StatusBadRequest || said(t, res).Say != sayCode {
			t.Fatalf("%q: %d %s", bad, res.Code, res.Body)
		}
	}
	l.untouched("malformed first codes", before, records)
	if res := finish(kamal, kamalCSRF, factor.Code(seed, l.now)); res.Code != http.StatusConflict || said(t, res).Say != sayKeyGone {
		t.Fatalf("Kamal's dialog: %d %s", res.Code, res.Body)
	}
	l.untouched("another admin's first code", before, records)

	// The right one, in Leyla's dialog, sets the code up.
	if res := finish(w.token, w.csrf, factor.Code(seed, l.now)); res.Code != http.StatusOK {
		t.Fatalf("the right first code: %d %s", res.Code, res.Body)
	}
	if r := l.audit(); len(l.all()) != records+1 || r[0].Action != "code-setup" || r[0].Actor != "Leyla Aliyeva" ||
		r[0].Say != "Leyla Aliyeva set up Rauf's code in person." {
		t.Fatalf("audit: %+v", r[0])
	}
	if c := l.codeOfPerson(w.rauf.ID); c.Set != l.now.Unix() || c.Afar || c.ShownUntil != 0 {
		t.Fatalf("Rauf's code: %+v", c)
	}
	page := l.page(w.token, "/people")
	if c := codeCell(t, page, "Rauf"); !strings.Contains(c, `data-setup=""`) || !strings.Contains(c, ">Set</span>") {
		t.Fatalf("Rauf's cell: %s", c)
	}

	// With a code set, nothing more is shown or taken.
	before, records = l.objects(), len(l.all())
	if res := l.change(w.token, w.csrf, "/api/people/code/show", body); res.Code != http.StatusConflict || said(t, res).Say != sayCodeSet {
		t.Fatalf("a key for a code set: %d %s", res.Code, res.Body)
	}
	if res := finish(w.token, w.csrf, factor.Code(seed, l.now)); res.Code != http.StatusConflict || said(t, res).Say != sayCodeSet {
		t.Fatalf("a first code for a code set: %d %s", res.Code, res.Body)
	}
	l.untouched("a code set", before, records)
}

// TestAKeyShownWaitsTwoMinutesAndOnlyTheLastOne: a key is gone two minutes
// after it was shown, and a key or setup code made after it ends it; its
// code is then taken by none of them.
func TestAKeyShownWaitsTwoMinutesAndOnlyTheLastOne(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	finish := func(seed factor.Seed) *httptest.ResponseRecorder {
		return l.change(w.token, w.csrf, "/api/people/code/finish", `{"id":"`+w.aysel.ID+`","code":"`+factor.Code(seed, l.now)+`"}`)
	}
	_, first := l.showFor(w, w.aysel.ID, 1)
	_, second := l.showFor(w, w.aysel.ID, 2)
	if first == second {
		t.Fatal("the same key twice")
	}
	if res := finish(first); res.Code != http.StatusUnprocessableEntity || said(t, res).Say != sayFirstCode {
		t.Fatalf("the first key after a second: %d %s", res.Code, res.Body)
	}
	l.now = l.now.Add(unlock.InPerson)
	if res := finish(second); res.Code != http.StatusConflict || said(t, res).Say != sayKeyGone {
		t.Fatalf("a key after two minutes: %d %s", res.Code, res.Body)
	}
	l.freshAgain(w)
	_, third := l.showFor(w, w.aysel.ID, 3)
	if res := l.change(w.token, w.csrf, "/api/people/code/setup", `{"id":"`+w.aysel.ID+`"}`); res.Code != http.StatusOK {
		t.Fatalf("a setup code: %d %s", res.Code, res.Body)
	}
	if res := finish(third); res.Code != http.StatusConflict || said(t, res).Say != sayKeyGone {
		t.Fatalf("a key after a setup code: %d %s", res.Code, res.Body)
	}
	if c := l.codeOfPerson(w.aysel.ID); c.Set != 0 {
		t.Fatalf("Aysel's code: %+v", c)
	}
}

// TestAnAdminMakesASetupCode: a setup code sets up a person's code from
// afar, so making one needs a fresh code. It goes out once, in that answer:
// good once and for a day, and from the person's own devices it shows them
// a key. A new one ends the one before. The audit log says when it ends,
// not what it is; a person with a code, or no one, gets none.
func TestAnAdminMakesASetupCode(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if r := l.assign(w, w.laptop.ID, w.rauf.ID, "Laptop"); r.StatusCode != http.StatusOK {
		t.Fatal(r.Status)
	}
	body := `{"id":"` + w.rauf.ID + `"}`
	l.netd.took()
	l.stale(w)
	l.refusedFresh(w, "/api/people/code/setup", body, "Making a setup code needs a code from your authenticator app. Your last one was 11 minutes ago, and Borte asks again after ten.")
	if c := l.codeOfPerson(w.rauf.ID); c.SetupUntil != 0 {
		t.Fatalf("a stale session made a setup code: %+v", c)
	}
	l.freshAgain(w)

	newSetup := func() setupMade {
		t.Helper()
		res := l.change(w.token, w.csrf, "/api/people/code/setup", body)
		if res.Code != http.StatusOK {
			t.Fatalf("a setup code: %d %s", res.Code, res.Body)
		}
		made := decoded[setupMade](t, res.Body)
		for _, f := range []string{made.Setup, strings.ReplaceAll(made.Setup, "-", ""), strings.ToLower(made.Setup)} {
			if strings.Contains(l.logs.String(), f) || strings.Contains(fmt.Sprint(l.all()), f) {
				t.Fatal("the setup code reached the log or the audit log")
			}
		}
		return made
	}
	first := newSetup()
	until := l.now.Add(unlock.SetupLife)
	if _, ok := factor.ParseSetup(first.Setup); !ok || first.Until != until.Unix() {
		t.Fatalf("the setup code: %+v", first)
	}
	r := l.audit()
	if r[0].Action != "code-setup" || r[0].Outcome != audit.Done || r[0].Actor != "Leyla Aliyeva" || r[0].Device != leylaAt ||
		r[0].Say != "Leyla Aliyeva made a setup code for Rauf, good once until "+until.UTC().Format("2 Jan 2006 15:04 UTC")+"." {
		t.Fatalf("audit: %+v", r[0])
	}
	use := func(typed string) unlock.Attempt {
		t.Helper()
		var at unlock.Attempt
		if err := l.db.Update(func(tx *bolt.Tx) error {
			var err error
			_, at, err = unlock.UseSetup(tx, l.keys, w.rauf.ID, w.laptop.ID, typed, l.now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return at
	}
	second := newSetup()
	if second.Setup == first.Setup {
		t.Fatal("the same setup code twice")
	}
	if at := use(first.Setup); at.OK {
		t.Fatal("the setup code before the last one still works")
	}
	if at := use(second.Setup); !at.OK {
		t.Fatal("the last setup code does not work from Rauf's laptop")
	}

	// Rauf with a code set, and someone who is not there, get none.
	l.giveCode(w.aysel.ID, w.phone.ID, 0)
	before, records := l.objects(), len(l.all())
	for _, c := range []struct {
		id   string
		code int
		say  string
	}{
		{w.aysel.ID, http.StatusConflict, sayCodeSet},
		{strings.Repeat("ab", 16), http.StatusNotFound, sayPersonGone},
	} {
		if res := l.change(w.token, w.csrf, "/api/people/code/setup", `{"id":"`+c.id+`"}`); res.Code != c.code || said(t, res).Say != c.say {
			t.Fatalf("%s: %d %s", c.id, res.Code, res.Body)
		}
	}
	l.untouched("no setup code", before, records)
}

// TestTheCodeDialogOffersSettingUpACode: a person with no code, or one
// waiting, can have it set up from their code dialog; one with a code set
// cannot. The setup dialog names the gate the person opens.
func TestTheCodeDialogOffersSettingUpACode(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	l.giveCode(w.aysel.ID, w.phone.ID, 0)
	page := l.page(w.token, "/people")
	shows(t, "the People page", page, `data-dialog="code-setup"`, "data-code-setup hidden",
		`data-person="Scan this with an authenticator app"`, `data-afar="Give {first} this setup code"`,
		"opens <strong>"+name+"</strong> on one of their own devices")
	if c := codeCell(t, page, "Rauf"); !strings.Contains(c, `data-setup="1"`) {
		t.Fatalf("Rauf's cell: %s", c)
	}
	if c := codeCell(t, page, "Aysel"); !strings.Contains(c, `data-setup=""`) {
		t.Fatalf("Aysel's cell: %s", c)
	}
}

// TestAddingADeviceInPersonOffersSettingUpTheirCode: a device added in
// person, for someone whose places need a code they have not set up, ends
// with the offer to set it up while they are there. Not for someone whose
// places are all kept open, nor for one with a code, nor for a device added
// by its public key, whose person is not there. The Devices page holds the
// step and the setup dialog.
func TestAddingADeviceInPersonOffersSettingUpTheirCode(t *testing.T) {
	l := newLab(t)
	w := newWorld(l)
	if e := added(t, l.adding(w, w.rauf.ID, "Laptop", "")); !e.SetUp {
		t.Fatalf("Rauf with no code: %+v", e.SetUp)
	}
	if e := added(t, l.adding(w, w.aysel.ID, "Laptop", "")); e.SetUp {
		t.Fatal("Aysel needs no code, and was offered one")
	}
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if e := added(t, l.adding(w, w.rauf.ID, "Tablet", k.PublicKey().String())); e.SetUp {
		t.Fatal("a device added by its public key offered setting up a code")
	}
	// Git kept always open for Engineering: nothing of Rauf's needs a code.
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git)+`,"open":`+strs(w.git)+`,"window":"10","people":`+strs(w.rauf.ID)+`}`)
	if e := added(t, l.adding(w, w.rauf.ID, "Phone", "")); e.SetUp {
		t.Fatal("Rauf with every place open was offered a code")
	}
	l.keeps(w.token, w.csrf, "/api/groups/change", `{"id":"`+w.eng.ID+`","name":"Engineering","places":`+strs(w.git)+`,"window":"10","people":`+strs(w.rauf.ID)+`}`)
	l.giveCode(w.rauf.ID, w.laptop.ID, 0)
	if e := added(t, l.adding(w, w.rauf.ID, "Watch", "")); e.SetUp {
		t.Fatal("Rauf with a code was offered another")
	}
	page := l.page(w.token, "/devices")
	shows(t, "the Devices page", page, `data-step="code" hidden`, "data-code-now", "Set up their code</span>",
		`data-dialog="code-setup"`, "opens <strong>"+name+"</strong> on one of their own devices")
}
