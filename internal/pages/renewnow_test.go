package pages

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/audit"
)

// TestRenewNowIsRecordedBeforeBorteOrders: an admin's Renew now reaches
// borted with the audit record still to write, and borted writes it before
// it orders. A refusal records nothing and says why, with when Renew now
// opens; a body that is not an empty object reaches nothing.
func TestRenewNowIsRecordedBeforeBorteOrders(t *testing.T) {
	l := newLab(t)
	token, csrf := l.signIn("Leyla Aliyeva", leylaAt)
	records := len(l.all())
	renew := func(body string) (int, reply) {
		t.Helper()
		w := l.change(token, csrf, "/api/certificate/renew", body)
		return w.Code, said(t, w)
	}

	// Without borte-certd's renewer, Borte says how root turns it on.
	if code, r := renew(`{}`); code != http.StatusConflict || r != (reply{Say: sayRenewOff}) {
		t.Errorf("with no renewer: %d %+v", code, r)
	}

	asked, ordered := 0, 0
	var refuse error
	l.renew = func(record func() error) error {
		asked++
		if refuse != nil {
			return refuse
		}
		if err := record(); err != nil {
			return err
		}
		ordered = len(l.all())
		return nil
	}
	l.serve()
	for _, body := range []string{``, `[]`, `null`, `{"now":"yes"}`, `{} {}`, `{"":""}`} {
		if code, r := renew(body); code != http.StatusBadRequest || r.Say != sayRead {
			t.Errorf("%q: %d %+v", body, code, r)
		}
	}
	if asked != 0 {
		t.Fatalf("a malformed body reached borted %d times", asked)
	}

	at := l.now.Add(4*24*time.Hour + 7*time.Minute)
	for _, c := range []struct {
		refuse error
		want   reply
	}{
		{ErrRenewRunning, reply{Say: "Borte is getting a new certificate already. The card follows it."}},
		{ErrRenewOff, reply{Say: "Borte does not renew this certificate. Root turns renewals on with: sudo borte certificate --lets-encrypt"}},
		{ErrRenewHand, reply{Say: "The DNS record for the next certificate is written by hand. The card shows it once it is due."}},
		{&RenewLater{At: at, Week: true}, reply{Say: "Borte got its last certificate less than a week ago, so Renew now waits until " + clock(at) +
			". That keeps Let's Encrypt's weekly limit clear.", Until: at.Unix()}},
		{&RenewLater{At: l.now.Add(9 * time.Minute)}, reply{Say: "The last try was less than fifteen minutes ago, so Renew now waits until " +
			clock(l.now.Add(9*time.Minute)) + ". That keeps Let's Encrypt's limit on failed checks clear.", Until: l.now.Add(9 * time.Minute).Unix()}},
		{errors.New("borte-certd: connection refused"), reply{Say: sayFailed}},
	} {
		refuse = c.refuse
		code, r := renew(`{}`)
		want := http.StatusConflict
		if c.want.Say == sayFailed {
			want = http.StatusInternalServerError
		}
		if code != want || r != c.want {
			t.Errorf("%v: %d %+v", c.refuse, code, r)
		}
	}
	if got := len(l.all()); got != records {
		t.Fatalf("refusals wrote %d records", got-records)
	}

	refuse = nil
	if code, r := renew(`{}`); code != http.StatusOK || r != (reply{}) {
		t.Fatalf("Renew now: %d %+v", code, r)
	}
	all := l.all()
	if len(all) != records+1 || ordered != records+1 {
		t.Fatalf("%d records, %d when borted ordered; want %d", len(all), ordered, records+1)
	}
	got, signedIn := all[len(all)-1], all[records-1]
	if got.Actor != "Leyla Aliyeva" || got.Device != leylaAt || got.Device != signedIn.Device || got.Action != "certificate-renew" ||
		got.Outcome != audit.Done || got.Say != "Leyla Aliyeva asked Borte to renew the pages' certificate now." || got.Time != l.now.Unix() {
		t.Errorf("the record: %+v", got)
	}
}

// TestEveryActionBorteRecordsHasItsWord: the audit page names every action
// borted writes, not as the bare key.
func TestEveryActionBorteRecordsHasItsWord(t *testing.T) {
	named := regexp.MustCompile(`Action:\s*"([a-z-]+)"|\.record\(now, "([a-z-]+)"|renewBy\(w, r, in, a\.\w+, "([a-z-]+)"`)
	seen := 0
	for _, dir := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range named.FindAllStringSubmatch(string(b), -1) {
				action := m[1] + m[2] + m[3]
				seen++
				if _, ok := kinds[action]; !ok {
					t.Errorf("%s records %q, which the audit page does not name", path, action)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 15 {
		t.Fatalf("found only %d actions: the scan does not read the source", seen)
	}
}
